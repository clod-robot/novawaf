package com.novawaf.admin.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.novawaf.admin.common.BusinessException;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;

/** 读取引擎写入 Redis 的 WAF 数据(与 C++ 控制台同一套 Key) */
@Service
public class WafRedisService {
    private final StringRedisTemplate redis;
    private final ObjectMapper om = new ObjectMapper();
    /** 业务线程池(ThreadPoolConfig#bizExecutor)：用于控制台聚合查询的并行 fan-out */
    private final Executor bizExecutor;

    public WafRedisService(StringRedisTemplate redis,
                           @Qualifier("bizExecutor") Executor bizExecutor) {
        this.redis = redis;
        this.bizExecutor = bizExecutor;
    }

    /** 解析 JSON 字符串为对象(失败返回原始结构) */
    @SuppressWarnings("unchecked")
    private Object parse(String s) {
        if (s == null) return null;
        try { return om.readValue(s, Object.class); }
        catch (Exception e) { return s; }
    }

    public Object getJson(String key) { return parse(redis.opsForValue().get(key)); }

    /** novawaf:logs —— 全量日志 JSON 数组, 支持分页切片(按倒序) */
    @SuppressWarnings("unchecked")
    public Map<String, Object> logs(int page, int size, String keyword) {
        Object obj = getJson("novawaf:logs");
        List<Object> all = (obj instanceof List) ? (List<Object>) obj : new ArrayList<>();
        Collections.reverse(all); // 最新在前
        List<Object> filtered = new ArrayList<>();
        if (keyword != null && !keyword.isBlank()) {
            String kw = keyword.toLowerCase();
            for (Object o : all) {
                if (String.valueOf(o).toLowerCase().contains(kw)) filtered.add(o);
            }
        } else {
            filtered.addAll(all);
        }
        long total = filtered.size();
        // page=0/负数或 size<=0 会让 subList 抛出 IllegalArgumentException 并返回 500；
        // 同时用 long 计算偏移量，避免大 page 造成 int 溢出后从负数下标切片。
        int safePage = Math.max(1, page);
        int safeSize = Math.min(Math.max(1, size), 200);
        long from = Math.min((long) (safePage - 1) * safeSize, total);
        long to = Math.min(from + safeSize, total);
        Map<String, Object> m = new HashMap<>();
        m.put("total", total);
        m.put("rows", filtered.subList((int) from, (int) to));
        return m;
    }

    public Object rules() {
        ensureRulesSeed();
        return getJson("novawaf:rules");
    }

    /** 引擎只消费 novawaf:rules, 管理端需负责灌入初始自定义规则集; 仅当键缺失/为空时写入, 不覆盖用户已编辑内容。
     *  规则库 = 通用攻击特征 + CVE 定向漏洞规则（国产组件/国际通用），与仓库 rules/cve_rules.json 一致（由 scripts/gen_java_rules.py 生成）。 */
    private static final String DEFAULT_RULES = "["
            + "{\"id\":1,\"name\":\"SQL注入-联合查询\",\"pattern\":\"union select\",\"category\":\"SQLi\",\"action\":\"block\",\"enabled\":true,\"group\":\"通用攻击特征\",\"severity\":\"critical\",\"desc\":\"UNION SELECT 联合查询注入特征\"},"
            + "{\"id\":2,\"name\":\"SQL注入-恒真绕过\",\"pattern\":\"' or '1'='1\",\"category\":\"SQLi\",\"action\":\"block\",\"enabled\":true,\"group\":\"通用攻击特征\",\"severity\":\"critical\",\"desc\":\"永真条件认证绕过\"},"
            + "{\"id\":4,\"name\":\"XSS-事件处理器\",\"pattern\":\"onerror=\",\"category\":\"XSS\",\"action\":\"block\",\"enabled\":true,\"group\":\"通用攻击特征\",\"severity\":\"high\",\"desc\":\"HTML 事件属性注入\"},"
            + "{\"id\":5,\"name\":\"命令执行-敏感文件\",\"pattern\":\"/etc/passwd\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"通用攻击特征\",\"severity\":\"critical\",\"desc\":\"读取 /etc/passwd 敏感文件\"},"
            + "{\"id\":6,\"name\":\"路径穿越\",\"pattern\":\"../\",\"category\":\"Traversal\",\"action\":\"block\",\"enabled\":true,\"group\":\"通用攻击特征\",\"severity\":\"high\",\"desc\":\"目录穿越 ../ 特征\"},"
            + "{\"id\":7,\"name\":\"XXE-外部实体\",\"pattern\":\"<!entity\",\"category\":\"XXE\",\"action\":\"block\",\"enabled\":true,\"group\":\"通用攻击特征\",\"severity\":\"high\",\"desc\":\"XML 外部实体注入\"},"
            + "{\"id\":8,\"name\":\"扫描器-Nikto\",\"pattern\":\"nikto\",\"category\":\"Scanner\",\"action\":\"log\",\"enabled\":true,\"group\":\"通用攻击特征\",\"severity\":\"medium\",\"desc\":\"Nikto 扫描器指纹\"},"
            + "{\"id\":9,\"name\":\"扫描器-Sqlmap\",\"pattern\":\"sqlmap\",\"category\":\"Scanner\",\"action\":\"block\",\"enabled\":true,\"group\":\"通用攻击特征\",\"severity\":\"high\",\"desc\":\"Sqlmap 扫描器指纹\"},"
            + "{\"id\":10,\"name\":\"信息探测-备份文件\",\"pattern\":\".bak\",\"category\":\"InfoLeak\",\"action\":\"block\",\"enabled\":true,\"group\":\"通用攻击特征\",\"severity\":\"medium\",\"desc\":\"备份文件探测（与引擎内置敏感后缀拦截一致置为 block）\"},"
            + "{\"id\":2001,\"name\":\"ThinkPHP 5.x invokefunction RCE\",\"pattern\":\"/think\\\\app/invokefunction\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国产组件\",\"cve\":\"CVE-2018-20062\",\"vulnName\":\"ThinkPHP 5.x 远程代码执行\",\"severity\":\"critical\",\"component\":\"ThinkPHP\",\"cvss\":9.8,\"year\":2018,\"desc\":\"ThinkPHP 5.x 未过滤控制器名，invokefunction 调用 call_user_func 执行任意代码\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2018-20062\"},"
            + "{\"id\":2002,\"name\":\"ThinkPHP 5.0.23 Request 反序列化 RCE\",\"pattern\":\"_method=__construct&filter[]\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国产组件\",\"cve\":\"CNVD-2018-24942\",\"vulnName\":\"ThinkPHP 5.0.23 远程代码执行\",\"severity\":\"critical\",\"component\":\"ThinkPHP\",\"cvss\":9.8,\"year\":2018,\"desc\":\"Request 类 __construct 覆盖 filter 导致 call_user_func 代码执行\",\"ref\":\"https://www.cnvd.org.cn/flaw/show/CNVD-2018-24942\"},"
            + "{\"id\":2003,\"name\":\"ThinkPHP 多语言 pearcmd 文件写 RCE\",\"pattern\":\"pearcmd\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国产组件\",\"cve\":\"CVE-2022-47945\",\"vulnName\":\"ThinkPHP 多语言模块命令执行\",\"severity\":\"critical\",\"component\":\"ThinkPHP\",\"cvss\":9.8,\"year\":2022,\"desc\":\"lang 参数目录穿越包含 pearcmd 写文件 getshell\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2022-47945\"},"
            + "{\"id\":2004,\"name\":\"Fastjson JdbcRowSetImpl 反序列化\",\"pattern\":\"com.sun.rowset.jdbcrowsetimpl\",\"category\":\"Deserialization\",\"action\":\"block\",\"enabled\":true,\"group\":\"国产组件\",\"cve\":\"CVE-2017-18349\",\"vulnName\":\"Fastjson <=1.2.24 反序列化 RCE\",\"severity\":\"critical\",\"component\":\"Fastjson\",\"cvss\":9.8,\"year\":2017,\"desc\":\"JdbcRowSetImpl gadget JNDI 加载远程类执行任意代码（亦覆盖 Weblogic XMLDecoder 同类 gadget）\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2017-18349\"},"
            + "{\"id\":2005,\"name\":\"Fastjson TemplatesImpl 反序列化\",\"pattern\":\"com.sun.org.apache.xalan.internal.xsltc.trax.templatesimpl\",\"category\":\"Deserialization\",\"action\":\"block\",\"enabled\":true,\"group\":\"国产组件\",\"cve\":\"CNVD-2022-40233\",\"vulnName\":\"Fastjson <=1.2.80 反序列化绕过 RCE\",\"severity\":\"critical\",\"component\":\"Fastjson\",\"cvss\":9.8,\"year\":2022,\"desc\":\"TemplatesImpl gadget 字节码加载执行任意代码\",\"ref\":\"https://www.cnvd.org.cn/flaw/show/CNVD-2022-40233\"},"
            + "{\"id\":2006,\"name\":\"Fastjson AutoType 绕过(java.lang.Class)\",\"pattern\":\"\\\"@type\\\":\\\"java.lang.class\\\"\",\"category\":\"Deserialization\",\"action\":\"block\",\"enabled\":true,\"group\":\"国产组件\",\"cve\":\"CNVD-2019-22238\",\"vulnName\":\"Fastjson 1.2.47 AutoType 绕过 RCE\",\"severity\":\"critical\",\"component\":\"Fastjson\",\"cvss\":9.8,\"year\":2019,\"desc\":\"java.lang.Class val 二次反序列化绕过 AutoType 黑名单\",\"ref\":\"https://www.cnvd.org.cn/flaw/show/CNVD-2019-22238\"},"
            + "{\"id\":2007,\"name\":\"Shiro-550 rememberMe 反序列化\",\"pattern\":\"rememberme=deleteme\",\"category\":\"Deserialization\",\"action\":\"block\",\"enabled\":true,\"group\":\"国产组件\",\"cve\":\"CVE-2016-4437\",\"vulnName\":\"Apache Shiro rememberMe 反序列化 RCE\",\"severity\":\"critical\",\"component\":\"Apache Shiro\",\"cvss\":9.8,\"year\":2016,\"desc\":\"硬编码 AES 密钥加密 rememberMe Cookie，反序列化 gadget 执行任意代码\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2016-4437\"},"
            + "{\"id\":2008,\"name\":\"Nacos 认证绕过(用户接口未授权)\",\"pattern\":\"/nacos/v1/auth/users?\",\"category\":\"AuthBypass\",\"action\":\"block\",\"enabled\":true,\"group\":\"国产组件\",\"cve\":\"CVE-2021-29441\",\"vulnName\":\"Nacos 认证绕过未授权访问\",\"severity\":\"high\",\"component\":\"Nacos\",\"cvss\":9.8,\"year\":2021,\"desc\":\"UA 伪造 serverIdentity 绕过认证，未授权枚举/新增用户\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2021-29441\"},"
            + "{\"id\":2009,\"name\":\"致远OA ajax.do 未授权文件上传\",\"pattern\":\"/seeyon/autoinstall.do.css/\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国产组件\",\"vulnName\":\"致远OA A8 未授权文件上传 RCE\",\"severity\":\"critical\",\"component\":\"致远OA(Seeyon)\",\"cvss\":9.8,\"year\":2021,\"desc\":\"autoinstall.do.css/../ 绕过认证访问 ajax.do 上传 webshell\"},"
            + "{\"id\":2010,\"name\":\"泛微OA BSH 远程代码执行\",\"pattern\":\"/weaver/bsh.servlet.bshmethod\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国产组件\",\"cve\":\"CNVD-2019-32204\",\"vulnName\":\"泛微 e-cology BSH RCE\",\"severity\":\"critical\",\"component\":\"泛微OA(Weaver)\",\"cvss\":9.8,\"year\":2019,\"desc\":\"bsh.servlet.BshServlet 未授权执行 BeanShell 脚本\",\"ref\":\"https://www.cnvd.org.cn/flaw/show/CNVD-2019-32204\"},"
            + "{\"id\":2011,\"name\":\"用友NC BSH 远程代码执行\",\"pattern\":\"/servlet/~ic/bsh.servlet.bsh.servletexec\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国产组件\",\"cve\":\"CNVD-2021-30167\",\"vulnName\":\"用友 NC BeanShell 远程代码执行\",\"severity\":\"critical\",\"component\":\"用友NC(Yonyou)\",\"cvss\":9.8,\"year\":2021,\"desc\":\"~ic/bsh.servlet.BshServlet 未授权执行 BeanShell\",\"ref\":\"https://www.cnvd.org.cn/flaw/show/CNVD-2021-30167\"},"
            + "{\"id\":2012,\"name\":\"海康威视 命令注入\",\"pattern\":\"/sdk/weblanguage\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国产组件\",\"cve\":\"CVE-2021-36260\",\"vulnName\":\"Hikvision 设备 webLanguage 命令注入 RCE\",\"severity\":\"critical\",\"component\":\"海康威视(Hikvision)\",\"cvss\":9.8,\"year\":2021,\"desc\":\"PUT /SDK/webLanguage 未过滤 $(cmd) 注入，root 权限执行\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2021-36260\"},"
            + "{\"id\":3001,\"name\":\"Log4Shell JNDI 注入\",\"pattern\":\"${jndi:\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2021-44228\",\"vulnName\":\"Apache Log4j2 JNDI 注入 RCE(Log4Shell)\",\"severity\":\"critical\",\"component\":\"Apache Log4j2\",\"cvss\":10.0,\"year\":2021,\"desc\":\"Log4j2 JNDI lookup 注入远程加载类执行任意代码，覆盖 ${${lower:...}} 大小写混淆\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2021-44228\"},"
            + "{\"id\":3002,\"name\":\"Log4Shell LDAP 协议特征\",\"pattern\":\"jndi:ldap://\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2021-44228\",\"vulnName\":\"Apache Log4j2 JNDI 注入 RCE(Log4Shell)\",\"severity\":\"critical\",\"component\":\"Apache Log4j2\",\"cvss\":10.0,\"year\":2021,\"desc\":\"拦截经分隔符混淆变形后的 ldap 协议 JNDI 引用\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2021-44228\"},"
            + "{\"id\":3003,\"name\":\"Log4Shell RMI 协议特征\",\"pattern\":\"jndi:rmi://\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2021-44228\",\"vulnName\":\"Apache Log4j2 JNDI 注入 RCE(Log4Shell)\",\"severity\":\"critical\",\"component\":\"Apache Log4j2\",\"cvss\":10.0,\"year\":2021,\"desc\":\"拦截经混淆变形后的 rmi 协议 JNDI 引用\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2021-44228\"},"
            + "{\"id\":3004,\"name\":\"Spring4Shell ClassLoader 操纵\",\"pattern\":\"class.module.classloader\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2022-22965\",\"vulnName\":\"Spring Framework ClassLoader RCE(Spring4Shell)\",\"severity\":\"critical\",\"component\":\"Spring Framework\",\"cvss\":9.8,\"year\":2022,\"desc\":\"绑定 class.module.classLoader 改写 Tomcat 日志配置写 JSP webshell\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2022-22965\"},"
            + "{\"id\":3005,\"name\":\"Struts2 S2-045 Content-Type 注入\",\"pattern\":\"(#_='multipart/form-data')\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2017-5638\",\"vulnName\":\"Struts2 Jakarta Multipart OGNL RCE(S2-045)\",\"severity\":\"critical\",\"component\":\"Apache Struts2\",\"cvss\":10.0,\"year\":2017,\"desc\":\"恶意 Content-Type 头触发 OGNL 表达式执行\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2017-5638\"},"
            + "{\"id\":3006,\"name\":\"Struts2 OGNL MemberAccess 覆盖\",\"pattern\":\"(#_memberaccess\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2017-5638\",\"vulnName\":\"Struts2 OGNL 注入(S2-045/046 系列)\",\"severity\":\"critical\",\"component\":\"Apache Struts2\",\"cvss\":10.0,\"year\":2017,\"desc\":\"OGNL 表达式覆盖 _memberAccess 安全管理执行任意代码\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2017-5638\"},"
            + "{\"id\":3007,\"name\":\"Confluence OGNL 注入 Runtime.exec\",\"pattern\":\"getruntime().exec(\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2022-26134\",\"vulnName\":\"Atlassian Confluence OGNL 注入 RCE\",\"severity\":\"critical\",\"component\":\"Atlassian Confluence\",\"cvss\":9.8,\"year\":2022,\"desc\":\"URI 中 OGNL 表达式 ${...} 注入执行 Runtime.exec（同锚点亦覆盖其他 Java RCE）\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2022-26134\"},"
            + "{\"id\":3008,\"name\":\"Citrix ADC 目录遍历 RCE\",\"pattern\":\"/vpn/../vpns/\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2019-19781\",\"vulnName\":\"Citrix ADC/Gateway 目录遍历 RCE\",\"severity\":\"critical\",\"component\":\"Citrix ADC\",\"cvss\":9.8,\"year\":2019,\"desc\":\"/vpn/../vpns/ 路径遍历写 Perl 脚本执行任意命令\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2019-19781\"},"
            + "{\"id\":3009,\"name\":\"F5 BIG-IP TMUI 路径绕过 RCE\",\"pattern\":\"/tmui/login.jsp/..;/\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2020-5902\",\"vulnName\":\"F5 BIG-IP TMUI 认证绕过 RCE\",\"severity\":\"critical\",\"component\":\"F5 BIG-IP\",\"cvss\":9.8,\"year\":2020,\"desc\":\"..; 路径混淆绕过 TMUI 认证执行任意命令\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2020-5902\"},"
            + "{\"id\":3010,\"name\":\"FortiOS SSLVPN 路径遍历\",\"pattern\":\"/remote/fgt_lang?lang=/\",\"category\":\"InfoLeak\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2018-13379\",\"vulnName\":\"Fortinet FortiOS SSLVPN 路径遍历读取会话\",\"severity\":\"critical\",\"component\":\"Fortinet FortiOS\",\"cvss\":9.8,\"year\":2018,\"desc\":\"fgt_lang lang 参数路径遍历读取 sslvpn_websession 窃取凭据\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2018-13379\"},"
            + "{\"id\":3011,\"name\":\"Pulse Secure 任意文件读取\",\"pattern\":\"/dana/html5acc/\",\"category\":\"InfoLeak\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2019-11510\",\"vulnName\":\"Pulse Secure VPN 任意文件读取\",\"severity\":\"critical\",\"component\":\"Pulse Secure\",\"cvss\":10.0,\"year\":2019,\"desc\":\"/dana-na/../dana/html5acc/ 未授权读取敏感文件与会话\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2019-11510\"},"
            + "{\"id\":3012,\"name\":\"Weblogic Console 认证绕过\",\"pattern\":\"_nfpb=true&_pagelabel\",\"category\":\"AuthBypass\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2020-14882\",\"vulnName\":\"Weblogic Console 认证绕过 RCE\",\"severity\":\"critical\",\"component\":\"Oracle Weblogic\",\"cvss\":9.8,\"year\":2020,\"desc\":\"双重编码 + _nfpb/_pageLabel 绕过 console 认证执行代码\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2020-14882\"},"
            + "{\"id\":3013,\"name\":\"Weblogic WLS-WSAT XMLDecoder 反序列化\",\"pattern\":\"/wls-wsat/\",\"category\":\"Deserialization\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2017-10271\",\"vulnName\":\"Weblogic WLS-WSAT XMLDecoder RCE\",\"severity\":\"critical\",\"component\":\"Oracle Weblogic\",\"cvss\":9.8,\"year\":2017,\"desc\":\"wls-wsat 组件 XMLDecoder 反序列化执行任意代码\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2017-10271\"},"
            + "{\"id\":3014,\"name\":\"JBoss EJBInvokerServlet 反序列化\",\"pattern\":\"/invoker/readonly\",\"category\":\"Deserialization\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2017-12149\",\"vulnName\":\"JBoss AS 6.x invoker/readonly 反序列化 RCE\",\"severity\":\"critical\",\"component\":\"JBoss\",\"cvss\":9.8,\"year\":2017,\"desc\":\"EJBInvokerServlet 未授权反序列化执行任意代码\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2017-12149\"},"
            + "{\"id\":3015,\"name\":\"JBoss JMXInvokerServlet 反序列化\",\"pattern\":\"/invoker/jmxinvokerservlet\",\"category\":\"Deserialization\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2015-7501\",\"vulnName\":\"JBoss JMXInvokerServlet 反序列化 RCE\",\"severity\":\"critical\",\"component\":\"JBoss\",\"cvss\":9.8,\"year\":2015,\"desc\":\"JMXInvokerServlet commons-collections gadget 反序列化 RCE\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2015-7501\"},"
            + "{\"id\":3016,\"name\":\"Shellshock Bash 环境变量注入\",\"pattern\":\"() { :;};\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2014-6271\",\"vulnName\":\"Bash Shellshock 环境变量命令注入\",\"severity\":\"critical\",\"component\":\"GNU Bash/CGI\",\"cvss\":10.0,\"year\":2014,\"desc\":\"() { :;}; 函数定义注入经 CGI 环境变量执行任意命令\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2014-6271\"},"
            + "{\"id\":3017,\"name\":\"Exchange ProxyShell 路径混淆\",\"pattern\":\"/autodiscover/autodiscover.json?\",\"category\":\"SSRF\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2021-34473\",\"vulnName\":\"Exchange Server ProxyShell 认证绕过 SSRF RCE\",\"severity\":\"critical\",\"component\":\"MS Exchange\",\"cvss\":9.8,\"year\":2021,\"desc\":\"autodiscover.json 显式 URL 绕过 ACL 访问后端 PowerShell\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2021-34473\"},"
            + "{\"id\":3018,\"name\":\"Exchange ProxyLogon SSRF\",\"pattern\":\"x-anonresource=\",\"category\":\"SSRF\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2021-26855\",\"vulnName\":\"Exchange Server ProxyLogon SSRF 写 webshell\",\"severity\":\"critical\",\"component\":\"MS Exchange\",\"cvss\":9.8,\"year\":2021,\"desc\":\"X-AnonResource Cookie SSRF 未授权访问 ECP 后端写 webshell\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2021-26855\"},"
            + "{\"id\":3019,\"name\":\"Solr Velocity 模板 RCE\",\"pattern\":\"params.resource.loader.enabled=true\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2019-0193\",\"vulnName\":\"Apache Solr VelocityResponseWriter RCE\",\"severity\":\"critical\",\"component\":\"Apache Solr\",\"cvss\":9.8,\"year\":2019,\"desc\":\"config API 开启 params.resource.loader 后 Velocity 模板注入执行命令\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2019-0193\"},"
            + "{\"id\":3020,\"name\":\"Drupalgeddon2 Render API RCE\",\"pattern\":\"element_parents=account/mail/\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2018-7600\",\"vulnName\":\"Drupal core Render API RCE(Drupalgeddon2)\",\"severity\":\"critical\",\"component\":\"Drupal\",\"cvss\":9.8,\"year\":2018,\"desc\":\"Form API #post_render 回调注入执行任意代码\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2018-7600\"},"
            + "{\"id\":3021,\"name\":\"Jenkins ScriptSecurity 沙箱绕过 RCE\",\"pattern\":\"descriptorbyname/org.jenkinsci.plugins.scriptsecurity.sandbox.groovy.securescriptwhiteloader\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2018-1000861\",\"vulnName\":\"Jenkins Stapler 路由绕过沙箱 RCE\",\"severity\":\"critical\",\"component\":\"Jenkins\",\"cvss\":9.8,\"year\":2018,\"desc\":\"Stapler 动态路由调用 ScriptSecurity 描述符方法绕过沙箱执行 Groovy\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2018-1000861\"},"
            + "{\"id\":3022,\"name\":\"Hadoop YARN 未授权 RCE\",\"pattern\":\"/ws/v1/cluster/apps/new-application\",\"category\":\"AuthBypass\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"vulnName\":\"Hadoop YARN ResourceManager 未授权命令执行\",\"severity\":\"high\",\"component\":\"Apache Hadoop\",\"cvss\":9.8,\"year\":2016,\"desc\":\"ResourceManager REST API 未授权创建 application 执行任意命令\"},"
            + "{\"id\":3023,\"name\":\"ActiveMQ Web控制台探测\",\"pattern\":\"/admin/test/systemproperties.jsp\",\"category\":\"InfoLeak\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"vulnName\":\"ActiveMQ Web Console 测试页信息泄露/利用入口\",\"severity\":\"medium\",\"component\":\"Apache ActiveMQ\",\"cvss\":7.5,\"year\":2015,\"desc\":\"默认 Web 控制台 test 页面泄露系统属性，常作为漏洞利用入口\"},"
            + "{\"id\":3024,\"name\":\"vCenter vROPS 插件文件上传\",\"pattern\":\"/ui/vropspluginui/rest/services/uploadova\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"国际通用\",\"cve\":\"CVE-2021-21972\",\"vulnName\":\"VMware vCenter vROPS 插件未授权文件上传 RCE\",\"severity\":\"critical\",\"component\":\"VMware vCenter\",\"cvss\":9.8,\"year\":2021,\"desc\":\"uploadova 接口未授权上传 tar 写 webshell\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2021-21972\"},"
            + "{\"id\":4001,\"name\":\"PHP 伪协议 php://input 代码执行\",\"pattern\":\"php://input\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"PHP漏洞防护\",\"cve\":\"CVE-2026-6735\",\"vulnName\":\"PHP URL 净化不当致伪协议绕过\",\"severity\":\"critical\",\"component\":\"PHP\",\"cvss\":9.8,\"year\":2026,\"desc\":\"php://input 读取原始请求体传入 include/eval 执行任意代码；PHP<8.2.31/8.3.31/8.4.21/8.5.6 存在 URL 净化缺陷可绕过过滤\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2026-6735\"},"
            + "{\"id\":4002,\"name\":\"PHP 伪协议 php://filter 源码读取\",\"pattern\":\"php://filter\",\"category\":\"LFI\",\"action\":\"block\",\"enabled\":true,\"group\":\"PHP漏洞防护\",\"cve\":\"CVE-2026-6735\",\"vulnName\":\"PHP URL 净化不当致伪协议绕过\",\"severity\":\"critical\",\"component\":\"PHP\",\"cvss\":9.8,\"year\":2026,\"desc\":\"php://filter 链式过滤器 base64 读取任意源码/配置文件，常与文件包含组合 getshell\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2026-6735\"},"
            + "{\"id\":4003,\"name\":\"PHP phar:// 反序列化\",\"pattern\":\"phar://\",\"category\":\"Deserialization\",\"action\":\"block\",\"enabled\":true,\"group\":\"PHP漏洞防护\",\"vulnName\":\"PHP phar 反序列化对象注入\",\"severity\":\"critical\",\"component\":\"PHP\",\"cvss\":9.8,\"year\":2026,\"desc\":\"phar:// 触发 PHAR 元数据反序列化，配合 POP 链执行任意代码（file_exists/is_dir 等均可触发）\"},"
            + "{\"id\":4004,\"name\":\"PHP data://text/plain 代码执行\",\"pattern\":\"data://text/plain\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"PHP漏洞防护\",\"vulnName\":\"PHP data 包装器远程代码执行\",\"severity\":\"critical\",\"component\":\"PHP\",\"cvss\":9.8,\"year\":2026,\"desc\":\"allow_url_include 开启时 data://text/plain;base64,<payload> 直接 include 执行任意 PHP 代码\"},"
            + "{\"id\":4005,\"name\":\"PHP expect:// 命令执行\",\"pattern\":\"expect://\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"PHP漏洞防护\",\"vulnName\":\"PHP expect 包装器命令执行\",\"severity\":\"critical\",\"component\":\"PHP\",\"cvss\":9.8,\"year\":2026,\"desc\":\"expect:// 包装器直接执行系统命令，无需上传文件\"},"
            + "{\"id\":4006,\"name\":\"PHP-CGI auto_prepend_file 参数注入\",\"pattern\":\"auto_prepend_file\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"PHP漏洞防护\",\"cve\":\"CVE-2026-109618\",\"vulnName\":\"PHP2Shell 未认证远程代码执行\",\"severity\":\"critical\",\"component\":\"PHP\",\"cvss\":9.2,\"year\":2026,\"desc\":\"PHP-CGI 模式下通过查询串注入 -d auto_prepend_file=php://input 执行请求体代码（PHP2Shell 利用链）\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2026-109618\"},"
            + "{\"id\":4007,\"name\":\"PHP-CGI allow_url_include 参数注入\",\"pattern\":\"allow_url_include\",\"category\":\"RCE\",\"action\":\"block\",\"enabled\":true,\"group\":\"PHP漏洞防护\",\"cve\":\"CVE-2026-109619\",\"vulnName\":\"PHP2Shell 未认证远程代码执行\",\"severity\":\"critical\",\"component\":\"PHP\",\"cvss\":9.2,\"year\":2026,\"desc\":\"PHP-CGI 模式下注入 -d allow_url_include=1 配合 data://php:// 包装器远程包含执行代码（PHP2Shell 利用链）\",\"ref\":\"https://nvd.nist.gov/vuln/detail/CVE-2026-109619\"}"
            + "]";

    public void ensureRulesSeed() {
        String cur = redis.opsForValue().get("novawaf:rules");
        if (cur == null || cur.isBlank() || "[]".equals(cur.trim())) {
            redis.opsForValue().set("novawaf:rules", DEFAULT_RULES);
            bumpRulesVersion();
        }
        // 版本元数据兜底：seed 后或历史数据缺 meta 时补齐，保证设置页版本信息完整
        Map<Object, Object> meta = redis.opsForHash().entries("novawaf:rules:meta");
        if (meta.get("updatedAt") == null) {
            int count = 0;
            Object arr = parse(redis.opsForValue().get("novawaf:rules"));
            if (arr instanceof List) count = ((List<?>) arr).size();
            Map<String, String> m = new HashMap<>();
            m.put("updatedAt", java.time.LocalDateTime.now()
                    .format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")));
            m.put("count", String.valueOf(count));
            m.put("source", "内置规则集(通用攻击特征+CVE定向)");
            redis.opsForHash().putAll("novawaf:rules:meta", m);
        }
    }

    /** 防护应用列表(novawaf:apps)，叠加每应用今日统计与引擎能力标签 */
    @SuppressWarnings("unchecked")
    public List<Map<String, Object>> apps() {
        Object obj = getJson("novawaf:apps");
        if (!(obj instanceof List)) return new ArrayList<>();
        long todayStartMin = ((long) (System.currentTimeMillis() / 1000) / 86400) * 86400 / 60; // 今日 0 点的分钟桶
        // 引擎已具备的防护能力（全局生效），按真实能力标注
        List<String> features = List.of("攻击防护", "CC防护", "BOT防护", "身份认证");
        // fan-out：每个应用的两次 Redis 读取(历史分钟桶 + 实时 stat)互不依赖，提交 bizExecutor 并行执行；
        // fan-in：按原配置顺序收集 Future，保证返回顺序稳定。
        List<CompletableFuture<Map<String, Object>>> futures = new ArrayList<>();
        for (Object o : (List<Object>) obj) {
            if (!(o instanceof Map)) continue;
            final Map<String, Object> a = (Map<String, Object>) o;
            futures.add(CompletableFuture
                    .supplyAsync(() -> buildAppRow(a, todayStartMin, features), bizExecutor)
                    .exceptionally(ex -> null));   // 单个应用失败不拖垮整表
        }
        List<Map<String, Object>> out = new ArrayList<>(futures.size());
        for (CompletableFuture<Map<String, Object>> f : futures) {
            try {
                Map<String, Object> row = f.join();
                if (row != null) out.add(row);
            } catch (Exception ignore) {}
        }
        return out;
    }

    /** 单应用聚合行构建(在工作线程执行)：Redis 读取失败只影响该行统计，不影响整表返回 */
    @SuppressWarnings("unchecked")
    private Map<String, Object> buildAppRow(Map<String, Object> a, long todayStartMin, List<String> features) {
        Object idO = a.get("id");
        String id = idO == null ? "" : String.valueOf(idO);
        long todayReq = 0, todayBlk = 0, qps = 0;
        // 今日请求/拦截：累加 novawaf:traffic:{id} 今日各分钟桶
        try {
            List<String> buckets = redis.opsForList().range("novawaf:traffic:" + id, 0, -1);
            if (buckets != null) for (String s : buckets) {
                Object bo = parse(s);
                if (!(bo instanceof Map)) continue;
                Map<String, Object> b = (Map<String, Object>) bo;
                if (toLong(b.get("t")) < todayStartMin) continue;
                todayReq += toLong(b.get("req"));
                todayBlk += toLong(b.get("blk"));
            }
        } catch (Exception ignore) {}
        // 实时 QPS：取 novawaf:traffic:stat:{id}
        try {
            Object so = getJson("novawaf:traffic:stat:" + id);
            if (so instanceof Map) qps = toLong(((Map<String, Object>) so).get("qps"));
        } catch (Exception ignore) {}
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("name", a.get("name"));
        m.put("host", a.get("host"));
        m.put("upstreamHost", a.get("upstreamHost"));
        m.put("upstreamPort", a.get("upstreamPort"));
        m.put("statsEnabled", Boolean.TRUE.equals(a.get("statsEnabled")));
        m.put("loginUrl", a.get("loginUrl") == null ? "" : a.get("loginUrl"));
        String mv = str(a.get("mode"));
        m.put("mode", "observe".equals(mv) ? "观察" : "maintenance".equals(mv) ? "维护" : "防护");
        m.put("todayReq", todayReq);
        m.put("todayBlock", todayBlk);
        m.put("qps", qps);
        m.put("features", features);
        return m;
    }

    /** 新增防护应用：校验后写回 novawaf:apps 并递增版本号触发引擎热加载 */
    @SuppressWarnings("unchecked")
    public synchronized void addApp(Map<String, Object> req) {
        List<Object> list = readApps();
        String host = str(req.get("host")).trim();
        String upHost = str(req.get("upstreamHost")).trim();
        long port = toLong(req.get("upstreamPort"));
        String name = str(req.get("name")).trim();
        if (host.isEmpty()) throw new BusinessException(400, "域名不能为空");
        if (upHost.isEmpty()) throw new BusinessException(400, "上游地址不能为空");
        if (port < 1 || port > 65535) throw new BusinessException(400, "上游端口非法(1-65535)");
        // host/上游必须是纯主机名或 IP，禁止协议头、路径、端口，否则会匹配不到应用或造成回环
        if (host.contains("://") || host.contains("/") || host.contains(":") || host.matches(".*\\s.*"))
            throw new BusinessException(400, "防护域名只能是主机名/IP(如 nac 或 192.168.100.2)，不能带 http://、路径或端口");
        if (upHost.contains("://") || upHost.contains("/") || upHost.matches(".*\\s.*"))
            throw new BusinessException(400, "上游地址只能是主机名/IP，不能带协议、路径或端口(端口单独填)");
        // 防回环：上游不能指向本机对外入口端口(如 443/80 经 nginx 又回到 WAF)
        if (port == 443 || port == 80)
            throw new BusinessException(400, "上游端口不能是 80/443(会与 nginx 入口形成回环)");
        for (Object o : list) {
            if (o instanceof Map && host.equalsIgnoreCase(str(((Map<String, Object>) o).get("host"))))
                throw new BusinessException(409, "域名已存在: " + host);
        }
        int maxId = 0;
        for (Object o : list) if (o instanceof Map) maxId = Math.max(maxId, (int) toLong(((Map<String, Object>) o).get("id")));
        Map<String, Object> app = new LinkedHashMap<>();
        app.put("id", maxId + 1);
        app.put("name", name.isEmpty() ? host : name);
        app.put("host", host);
        app.put("upstreamHost", upHost);
        app.put("upstreamPort", (int) port);
        app.put("statsEnabled", Boolean.TRUE.equals(req.get("statsEnabled")));
        app.put("loginUrl", normLoginUrl(req.get("loginUrl")));
        String mode = normMode(req.get("mode"));
        // 全局防护关闭且未显式指定模式时降为观察：否则默认 protect 会被拒，等于全局关闭期间无法新增应用
        if ("off".equals(getWafMode()) && "protect".equals(mode) && !req.containsKey("mode")) mode = "observe";
        assertProtectAllowed(mode);
        app.put("mode", mode);
        app.put("default", false);
        list.add(app);
        persistApps(list);
    }

    /** 归一化运行模式：protect(防护)/observe(观察)/maintenance(维护) */
    private String normMode(Object o) {
        String v = str(o);
        return ("observe".equals(v) || "maintenance".equals(v)) ? v : "protect";
    }

    /**
     * 全局防护关闭(off)时禁止单应用开启防护：总开关优先。
     * 若不拦截，会出现"应用显示防护模式、实际引擎全局观察不拦截"的误导状态。
     */
    private void assertProtectAllowed(String mode) {
        if ("protect".equals(mode) && "off".equals(getWafMode()))
            throw new BusinessException(400,
                    "全局防护已关闭，单个应用无法开启防护模式；请先在「系统设置 → 全局防护模式」切换到 hidden/public");
    }

    /** 归一化登录页地址：允许空、http(s):// 绝对地址、以 / 开头的同源路径；其余一律拒绝 */
    private String normLoginUrl(Object o) {
        String v = str(o).trim();
        if (v.isEmpty()) return "";
        if (!(v.startsWith("/") || v.startsWith("http://") || v.startsWith("https://")))
            throw new BusinessException(400, "登录页地址必须是 http(s):// 开头的完整地址，或以 / 开头的站内路径");
        if (v.matches(".*\\s.*")) throw new BusinessException(400, "登录页地址不能包含空白字符");
        return v;
    }

    /** 设置应用运行模式 */
    @SuppressWarnings("unchecked")
    public synchronized void setAppMode(String id, String mode) {
        String m = normMode(mode);
        assertProtectAllowed(m);
        List<Object> list = readApps();
        boolean found = false;
        for (Object o : list) {
            if (o instanceof Map && id.equals(str(((Map<String, Object>) o).get("id")))) {
                ((Map<String, Object>) o).put("mode", m);
                found = true;
                break;
            }
        }
        if (!found) throw new BusinessException(404, "应用不存在: id=" + id);
        persistApps(list);
    }

    /** 修改防护应用 */
    @SuppressWarnings("unchecked")
    public synchronized void updateApp(String id, Map<String, Object> req) {
        List<Object> list = readApps();
        String host = str(req.get("host")).trim();
        String upHost = str(req.get("upstreamHost")).trim();
        long port = toLong(req.get("upstreamPort"));
        String name = str(req.get("name")).trim();
        if (host.isEmpty()) throw new BusinessException(400, "域名不能为空");
        if (upHost.isEmpty()) throw new BusinessException(400, "上游地址不能为空");
        if (port < 1 || port > 65535) throw new BusinessException(400, "上游端口非法(1-65535)");
        if (host.contains("://") || host.contains("/") || host.contains(":") || host.matches(".*\\s.*"))
            throw new BusinessException(400, "防护域名只能是主机名/IP(如 nac 或 192.168.100.2)，不能带 http://、路径或端口");
        if (upHost.contains("://") || upHost.contains("/") || upHost.matches(".*\\s.*"))
            throw new BusinessException(400, "上游地址只能是主机名/IP，不能带协议、路径或端口(端口单独填)");
        if (port == 443 || port == 80)
            throw new BusinessException(400, "上游端口不能是 80/443(会与 nginx 入口形成回环)");
        boolean found = false;
        for (Object o : list) {
            if (!(o instanceof Map)) continue;
            @SuppressWarnings("unchecked")
            Map<String, Object> a = (Map<String, Object>) o;
            if (!id.equals(str(a.get("id")))) continue;
            // 域名变更时校验不与其它应用重复
            if (!host.equalsIgnoreCase(str(a.get("host")))) {
                for (Object o2 : list) {
                    if (o2 instanceof Map && o2 != o
                            && host.equalsIgnoreCase(str(((Map<String, Object>) o2).get("host"))))
                        throw new BusinessException(409, "域名已存在: " + host);
                }
            }
            a.put("name", name.isEmpty() ? host : name);
            a.put("host", host);
            a.put("upstreamHost", upHost);
            a.put("upstreamPort", (int) port);
            if (req.containsKey("statsEnabled")) a.put("statsEnabled", Boolean.TRUE.equals(req.get("statsEnabled")));
            if (req.containsKey("loginUrl")) a.put("loginUrl", normLoginUrl(req.get("loginUrl")));
            if (req.containsKey("mode")) {
                String m2 = normMode(req.get("mode"));
                assertProtectAllowed(m2);
                a.put("mode", m2);
            }
            found = true;
            break;
        }
        if (!found) throw new BusinessException(404, "应用不存在: id=" + id);
        persistApps(list);
    }

    /** 删除防护应用 */
    @SuppressWarnings("unchecked")
    public synchronized void deleteApp(String id) {
        List<Object> list = readApps();
        list.removeIf(o -> o instanceof Map && id.equals(str(((Map<String, Object>) o).get("id"))));
        persistApps(list);
    }

    @SuppressWarnings("unchecked")
    private List<Object> readApps() {
        List<Object> list = new ArrayList<>();
        Object cur = getJson("novawaf:apps");
        if (cur instanceof List) list.addAll((List<Object>) cur);
        return list;
    }

    private void persistApps(List<Object> list) {
        try {
            redis.opsForValue().set("novawaf:apps", om.writeValueAsString(list));
            redis.opsForValue().increment("novawaf:apps:version");   // 触发引擎热加载
        } catch (Exception e) {
            throw new BusinessException(500, "写入应用配置失败: " + e.getMessage());
        }
    }

    public Object stats() { return getJson("novawaf:stats"); }

    /** novawaf:ioc 是 CSV 文本, 解析为表格行 */
    public List<Map<String, String>> ioc() {
        String raw = redis.opsForValue().get("novawaf:ioc");
        List<Map<String, String>> rows = new ArrayList<>();
        if (raw == null) return rows;
        for (String line : raw.split("\\R")) {
            if (line.isBlank() || line.startsWith("#")) continue;
            String[] f = line.split(",", -1);
            if (f.length < 2) continue;
            Map<String, String> m = new LinkedHashMap<>();
            m.put("type", f[0]);
            m.put("value", f.length > 1 ? f[1] : "");
            m.put("severity", f.length > 2 ? f[2] : "");
            m.put("source", f.length > 3 ? f[3] : "");
            m.put("note", f.length > 4 ? f[4] : "");
            rows.add(m);
        }
        return rows;
    }

    /** novawaf:meta 是 hash, 必须用 hash 读(否则 WRONGTYPE) */
    public Map<String, String> iocMeta() {
        Map<Object, Object> raw = redis.opsForHash().entries("novawaf:meta");
        Map<String, String> m = new LinkedHashMap<>();
        if (raw != null) raw.forEach((k, v) -> m.put(String.valueOf(k), String.valueOf(v)));
        return m;
    }

    /** 最近 N 条事件(novawaf:events 是 Redis List) */
    public List<Object> events(int limit) {
        List<String> raw = redis.opsForList().range("novawaf:events", -limit, -1);
        List<Object> out = new ArrayList<>();
        if (raw != null) {
            Collections.reverse(raw);
            for (String s : raw) out.add(parse(s));
        }
        return out;
    }

    /** 攻击源真实计数(今天+昨天分桶合并): 与 TraceService 同源, 供仪表盘攻击源 TOP 使用 */
    private Map<String, Long> traceCntByIp() {
        Map<String, Long> byIp = new HashMap<>();
        java.time.LocalDate today = java.time.LocalDate.now(java.time.ZoneId.of("Asia/Shanghai"));
        // 当日口径：只读今天的分桶，跨天自然清零
        String day = today.toString().replace("-", "");
        Map<Object, Object> cnt = redis.opsForHash().entries("novawaf:trace:cnt:" + day);
        for (Map.Entry<Object, Object> en : cnt.entrySet())
            byIp.merge(String.valueOf(en.getKey()), toLong(en.getValue()), Long::sum);
        return byIp;
    }

    /** 实时 QPS 采样环形序列(novawaf:qps:ring, 每次 dashboard 调用采 1 点, 保留 120 点) */
    private List<Long> sampleQpsRing(long qps) {
        try {
            redis.opsForList().rightPush("novawaf:qps:ring", String.valueOf(qps));
            redis.opsForList().trim("novawaf:qps:ring", -120, -1);
            List<String> raw = redis.opsForList().range("novawaf:qps:ring", 0, -1);
            List<Long> out = new ArrayList<>();
            if (raw != null) for (String s : raw) out.add(toLong(s));
            return out;
        } catch (Exception e) {
            return List.of(qps);
        }
    }

    /** 仪表盘聚合: 全部指标统一为"当日 00:00~24:00"口径 */
    @SuppressWarnings("unchecked")
    public Map<String, Object> dashboard() {
        Map<String, Object> out = new LinkedHashMap<>();
        final java.time.ZoneId zone = java.time.ZoneId.of("Asia/Shanghai");
        final java.time.LocalDate today = java.time.LocalDate.now(zone);
        final long dayStartSec = today.atStartOfDay(zone).toEpochSecond();   // 当日 0 点(秒)
        final long dayStartMin = dayStartSec / 60;                            // 当日 0 点(分钟桶)
        out.put("rangeStart", dayStartSec);
        out.put("rangeEnd", dayStartSec + 86400);

        // 1) 今日流量：聚合所有 novawaf:traffic:{appId} 的当日已完成分钟桶（stat 键只是进行中桶，跳过）
        long req = 0, pv = 0, blk = 0, a4 = 0, a5 = 0, qps = 0;
        Set<String> sess = new HashSet<>(), ips = new HashSet<>(), atk = new HashSet<>();
        try {
            Set<String> keys = redis.keys("novawaf:traffic:*");
            if (keys != null) for (String k : keys) {
                if (k.contains(":stat:")) continue;   // 实时进行中桶单独取 qps
                List<String> buckets = redis.opsForList().range(k, 0, -1);
                if (buckets == null) continue;
                for (String s : buckets) {
                    Object bo = parse(s);
                    if (!(bo instanceof Map)) continue;
                    Map<String, Object> b = (Map<String, Object>) bo;
                    if (toLong(b.get("t")) < dayStartMin) continue;   // 只算今日
                    req += toLong(b.get("req")); pv += toLong(b.get("pv"));
                    blk += toLong(b.get("blk")); a4 += toLong(b.get("a4")); a5 += toLong(b.get("a5"));
                    addAll(sess, b.get("sess")); addAll(ips, b.get("ip")); addAll(atk, b.get("atk"));
                }
            }
            // 实时 QPS 仍取 stat 键
            Set<String> statKeys = redis.keys("novawaf:traffic:stat:*");
            if (statKeys != null) for (String k : statKeys) {
                Object o = getJson(k);
                if (o instanceof Map) qps = Math.max(qps, toLong(((Map<String, Object>) o).get("qps")));
            }
        } catch (Exception ignore) {}
        Map<String, Object> traffic = new LinkedHashMap<>();
        traffic.put("req", req); traffic.put("pv", pv); traffic.put("uv", sess.size());
        traffic.put("ip", ips.size()); traffic.put("blk", blk); traffic.put("a4", a4);
        traffic.put("a5", a5); traffic.put("atk", atk.size()); traffic.put("qps", qps);
        out.put("traffic", traffic);
        // QPS 采样序列(环形 120 点): 供实时 QPS 走势图
        out.put("qpsSeries", sampleQpsRing(qps));

        // 2) 全局统计
        Object stats = getJson("novawaf:stats");
        out.put("stats", stats == null ? Map.of() : stats);

        // 3) 事件聚合一律限定今日：扩大读取窗口后按 ts 过滤
        List<Object> allEvs = events(5000);
        List<Object> evs = new ArrayList<>();
        Map<String, Long> byCat = new HashMap<>(), byRule = new HashMap<>(), byAction = new HashMap<>();
        TreeMap<Long, Long> trend = new TreeMap<>();
        for (Object e : allEvs) {
            if (!(e instanceof Map)) continue;
            Map<String, Object> ev = (Map<String, Object>) e;
            long ts = toLong(ev.get("ts"));
            if (ts < dayStartSec) continue;          // 只保留今日事件
            evs.add(ev);
            inc(byCat, str(ev.get("category")));
            inc(byRule, str(ev.get("ruleId")));
            inc(byAction, str(ev.get("action")));
            inc(trend, (ts / 3600) * 3600);          // 今日按小时桶
        }
        out.put("byCategory", byCat);
        out.put("byRule", byRule);
        out.put("byAction", byAction);
        // 攻击源 TOP：引擎按天分桶的持久计数，只读今天
        out.put("topIps", topN(traceCntByIp(), 10));
        // 趋势：固定当日 00:00~24:00 共 24 个小时点，缺省补零
        List<Map<String, Object>> trendArr = new ArrayList<>();
        for (int i = 0; i < 24; i++) {
            long t = dayStartSec + i * 3600L;
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("t", t); p.put("count", trend.getOrDefault(t, 0L)); trendArr.add(p);
        }
        out.put("trend", trendArr);
        out.put("events", evs.size() > 30 ? evs.subList(0, 30) : evs);

        // 4) 今日访问明细聚合(状态/国家/客户端/系统/受访域名/来源域名/受访页面)
        out.putAll(accessAgg(20000, dayStartSec));
        return out;
    }

    /** 聚合 novawaf:access 访问日志流；sinceSec>0 时只统计该时刻之后的记录（当日口径） */
    @SuppressWarnings("unchecked")
    private Map<String, Object> accessAgg(int limit, long sinceSec) {
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Long> byStatus = new HashMap<>(), byCountry = new HashMap<>();
        Map<String, Long> byBrowser = new HashMap<>(), byOs = new HashMap<>();
        Map<String, Long> byHost = new HashMap<>(), byReferer = new HashMap<>();
        Map<String, Long> pageCnt = new HashMap<>();
        long total = 0;
        try {
            List<String> raw = redis.opsForList().range("novawaf:access", -limit, -1);
            if (raw != null) for (String s : raw) {
                Object o = parse(s);
                if (!(o instanceof Map)) continue;
                Map<String, Object> r = (Map<String, Object>) o;
                // access 明细时间字段是 t（短键），兼容历史 ts
                long rts = toLong(r.get("t"));
                if (rts == 0) rts = toLong(r.get("ts"));
                if (sinceSec > 0 && rts < sinceSec) continue;   // 只统计今日
                total++;
                String st = str(r.get("st"));
                inc(byStatus, st.isEmpty() ? "0" : st);
                String cty = str(r.get("cty"));
                inc(byCountry, cty.isEmpty() ? "未知" : cty);
                String ua = str(r.get("ua"));
                inc(byBrowser, browserOf(ua));
                inc(byOs, osOf(ua));
                String host = str(r.get("host"));
                inc(byHost, host.isEmpty() ? "-" : host);
                inc(byReferer, refererDomainOf(str(r.get("ref"))));
                inc(pageCnt, str(r.get("p")));
            }
        } catch (Exception ignore) {}
        out.put("accessTotal", total);
        out.put("byStatus", topN(byStatus, 15));
        out.put("byCountry", topN(byCountry, 15));
        out.put("byBrowser", topN(byBrowser, 10));
        out.put("byOs", topN(byOs, 10));
        out.put("byHost", topN(byHost, 15));
        out.put("byReferer", topN(byReferer, 15));
        out.put("topPages", topN(pageCnt, 15));
        return out;
    }

    private String browserOf(String ua) {
        if (ua == null || ua.isBlank()) return "未知";
        String u = ua.toLowerCase();
        if (u.contains("edg/")) return "Edge";
        if (u.contains("chrome/")) return "Chrome";
        if (u.contains("firefox/")) return "Firefox";
        if (u.contains("safari/")) return "Safari";
        if (u.contains("sqlmap")) return "sqlmap";
        if (u.contains("curl")) return "curl";
        if (u.contains("python")) return "Python";
        if (u.contains("go-http")) return "Go-http";
        return "其他";
    }
    private String osOf(String ua) {
        if (ua == null || ua.isBlank()) return "未知";
        String u = ua.toLowerCase();
        if (u.contains("windows")) return "Windows";
        if (u.contains("android")) return "Android";
        if (u.contains("iphone") || u.contains("ipad")) return "iOS";
        if (u.contains("mac os") || u.contains("macintosh")) return "macOS";
        if (u.contains("linux")) return "Linux";
        return "其他";
    }
    private String refererDomainOf(String ref) {
        if (ref == null || ref.isBlank()) return "直接访问";
        try {
            String s = ref;
            int p = s.indexOf("://");
            if (p >= 0) s = s.substring(p + 3);
            int slash = s.indexOf('/');
            if (slash >= 0) s = s.substring(0, slash);
            int q = s.indexOf('?');
            if (q >= 0) s = s.substring(0, q);
            return s.isEmpty() ? "直接访问" : s;
        } catch (Exception e) { return "直接访问"; }
    }

    private long toLong(Object o) { if (o == null) return 0; try { return Long.parseLong(String.valueOf(o)); } catch (Exception e) { return 0; } }
    private String str(Object o) { return o == null ? "" : String.valueOf(o); }
    private void inc(Map<String, Long> m, String k) { if (k == null || k.isEmpty()) return; m.merge(k, 1L, Long::sum); }
    private void inc(Map<Long, Long> m, Long k) { m.merge(k, 1L, Long::sum); }
    @SuppressWarnings("unchecked")
    private void addAll(Set<String> set, Object o) { if (o instanceof List) for (Object x : (List<Object>) o) set.add(String.valueOf(x)); }
    private List<Map<String, Object>> topN(Map<String, Long> m, int n) {
        return m.entrySet().stream().sorted((a, b) -> Long.compare(b.getValue(), a.getValue())).limit(n)
                .map(e -> { Map<String, Object> p = new LinkedHashMap<>(); p.put("name", e.getKey()); p.put("value", e.getValue()); return p; })
                .toList();
    }

    /** bump 规则版本号触发引擎热加载 */
    public void bumpRulesVersion() {
        redis.opsForValue().increment("novawaf:rules:version");
    }

    public void setRules(String json) {
        redis.opsForValue().set("novawaf:rules", json);
        bumpRulesVersion();
        // 规则版本元数据：设置页展示可维护的版本管理（条数/更新时间/来源）
        int count = 0;
        Object arr = parse(json);
        if (arr instanceof List) count = ((List<?>) arr).size();
        Map<String, String> meta = new HashMap<>();
        meta.put("updatedAt", java.time.LocalDateTime.now()
                .format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")));
        meta.put("count", String.valueOf(count));
        meta.putIfAbsent("source", "内置规则集(通用攻击特征+CVE定向)");
        redis.opsForHash().putAll("novawaf:rules:meta", meta);
    }

    /* ---------- 全局防护模式（WAF 指纹三态） ---------- */

    /** 读取全局防护模式：hidden(默认)/public/off。键缺失或非法值一律回退 hidden（fail-safe，与引擎一致）。 */
    public String getWafMode() {
        String v = redis.opsForValue().get("novawaf:wafmode");
        if (v == null) return "hidden";
        v = v.trim().toLowerCase();
        return ("public".equals(v) || "off".equals(v)) ? v : "hidden";
    }

    /** 设置全局防护模式：hidden(开启且隐藏指纹)/public(开启且公开指纹)/off(关闭防护仅观察)。引擎热路径 2s 内生效。
     *  @return 切到 off 时处于防护模式、将不再生效的应用数（其它模式返回 0） */
    @SuppressWarnings("unchecked")
    public int setWafMode(String mode) {
        String m = mode == null ? "" : mode.trim().toLowerCase();
        if (!m.equals("hidden") && !m.equals("public") && !m.equals("off"))
            throw new BusinessException(400, "非法模式: " + mode + " (可选 hidden/public/off)");
        redis.opsForValue().set("novawaf:wafmode", m);
        if (!"off".equals(m)) return 0;
        // 引擎全局 OFF 会强制 appMode=观察，此处统计受影响的防护应用，便于前端明确提示
        int n = 0;
        for (Object o : readApps())
            if (o instanceof Map && "protect".equals(str(((Map<String, Object>) o).get("mode")))) n++;
        return n;
    }

    /* ---------- 拟态防御（动态指纹/移动目标防御） ---------- */

    /**
     * 查询拟态防御配置与引擎当前人格。
     * 配置存 novawaf:mimic(hash): enabled/windowMin/salt；salt 不下发，只告知是否已设置。
     * 引擎回写 novawaf:mimic:status(hash): persona/banner/blockStatus/cookieName/slotEnd 供预览。
     */
    public Map<String, Object> getMimic() {
        Map<Object, Object> raw = redis.opsForHash().entries("novawaf:mimic");
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("enabled", "1".equals(str(raw.get("enabled"))));
        int w = 60;
        try { w = Integer.parseInt(str(raw.get("windowMin"))); } catch (Exception ignore) {}
        m.put("windowMin", w < 5 ? 60 : Math.min(w, 1440));
        m.put("saltSet", !str(raw.get("salt")).isEmpty());
        // 引擎回写的当前人格（未启用/引擎未上报时为空对象）
        Map<Object, Object> st = redis.opsForHash().entries("novawaf:mimic:status");
        Map<String, Object> status = new LinkedHashMap<>();
        st.forEach((k, v) -> status.put(String.valueOf(k), String.valueOf(v)));
        m.put("status", status);
        return m;
    }

    /** 设置拟态防御开关与轮换窗口（分钟，5-1440）。引擎热路径 2s 内生效。 */
    public void setMimic(boolean enabled, int windowMin) {
        if (windowMin < 5 || windowMin > 1440)
            throw new BusinessException(400, "轮换窗口须在 5-1440 分钟之间: " + windowMin);
        Map<String, String> m = new HashMap<>();
        m.put("enabled", enabled ? "1" : "0");
        m.put("windowMin", String.valueOf(windowMin));
        redis.opsForHash().putAll("novawaf:mimic", m);
    }

    /** 一键轮换盐：全部人格序列立即更换（已在探测的攻击者结论即刻失效）。返回新盐末 4 位供确认。 */
    public String rotateMimicSalt() {
        java.security.SecureRandom rnd = new java.security.SecureRandom();
        StringBuilder sb = new StringBuilder(32);
        for (int i = 0; i < 32; i++) sb.append("0123456789abcdef".charAt(rnd.nextInt(16)));
        String salt = sb.toString();
        redis.opsForHash().put("novawaf:mimic", "salt", salt);
        return salt.substring(salt.length() - 4);
    }

    /* ---------- CVE 虚拟补丁（应急漏洞热防护） ---------- */

    private static final String CVE_KEY = "novawaf:cve_patch";
    private static final String CVE_VER_KEY = "novawaf:cve_patch:version";
    private static final String REGEX_KEY = "novawaf:regex_patch";
    private static final String REGEX_VER_KEY = "novawaf:regex_patch:version";
    private static final int CVE_MAX_PATCHES = 500;
    private static final int REGEX_MAX_PATCHES = 100;
    private static final int REGEX_MAX_PATTERN = 256;
    private static final java.util.regex.Pattern CVE_NO =
            java.util.regex.Pattern.compile("^[A-Za-z]{2,6}-[0-9A-Za-z-]{2,30}$");
    // 典型 ReDoS 形态：组内含量词且组外再叠量词，与引擎端 regex_patch.h 护栏一致
    private static final java.util.regex.Pattern NESTED_QUANT =
            java.util.regex.Pattern.compile("\\([^()]*[+*{][^()]*\\)[+*{]");

    /** 补丁列表 + 版本号（字面量） */
    @SuppressWarnings("unchecked")
    public Map<String, Object> cvePatch() {
        Map<String, Object> m = new LinkedHashMap<>();
        Object arr = parse(redis.opsForValue().get(CVE_KEY));
        m.put("patches", arr instanceof List ? (List<Object>) arr : List.of());
        m.put("version", toLong(redis.opsForValue().get(CVE_VER_KEY)));
        return m;
    }

    /** 补丁列表 + 版本号（正则） */
    @SuppressWarnings("unchecked")
    public Map<String, Object> regexPatch() {
        Map<String, Object> m = new LinkedHashMap<>();
        Object arr = parse(redis.opsForValue().get(REGEX_KEY));
        m.put("patches", arr instanceof List ? (List<Object>) arr : List.of());
        m.put("version", toLong(redis.opsForValue().get(REGEX_VER_KEY)));
        return m;
    }

    /** 字面量补丁整包下发 */
    public synchronized void saveCvePatch(String json) {
        savePatch(json, CVE_KEY, CVE_VER_KEY, false);
    }

    /** 正则补丁整包下发 */
    public synchronized void saveRegexPatch(String json) {
        savePatch(json, REGEX_KEY, REGEX_VER_KEY, true);
    }

    /**
     * 保存整包补丁 JSON：服务端校验并规范化（未知字段丢弃），写 Redis 并 bump 版本号，
     * 引擎 60s 轮询热加载（字段口径与 CvePatchSet/RegexPatchSet::loadFromJson 一一对应）。
     * regexMode 下 match 按正则校验：≤256 字符、可编译、拒绝嵌套量词 ReDoS 形态。
     */
    @SuppressWarnings("unchecked")
    private void savePatch(String json, String dataKey, String verKey, boolean regexMode) {
        Object root = parse(json);
        if (!(root instanceof List))
            throw new BusinessException(400, "补丁格式错误: 顶层必须是 JSON 数组 [{...}, ...]");
        List<Object> in = (List<Object>) root;
        int maxPatches = regexMode ? REGEX_MAX_PATCHES : CVE_MAX_PATCHES;
        if (in.size() > maxPatches)
            throw new BusinessException(400, "补丁数量超限: 最多 " + maxPatches + " 条, 当前 " + in.size());
        List<Map<String, Object>> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        int idx = 0;
        for (Object o : in) {
            idx++;
            if (!(o instanceof Map))
                throw new BusinessException(400, "第 " + idx + " 条不是对象");
            Map<String, Object> src = (Map<String, Object>) o;
            String cve = str(src.get("cve")).trim();
            if (cve.isEmpty())
                throw new BusinessException(400, "第 " + idx + " 条缺少必填字段 cve");
            if (cve.length() > 64 || !CVE_NO.matcher(cve).matches())
                throw new BusinessException(400, "第 " + idx + " 条 cve 编号格式非法: " + cve
                        + " (应为 CVE-2024-12345 / CNVD-2024-12345 形式)");
            if (!seen.add(cve.toUpperCase()))
                throw new BusinessException(409, "CVE 编号重复: " + cve);
            String match = str(src.get("match"));
            if (match.isEmpty())
                throw new BusinessException(400, cve + " 缺少必填字段 match(" + (regexMode ? "正则表达式" : "匹配串") + ")");
            if (regexMode) {
                if (match.length() > REGEX_MAX_PATTERN)
                    throw new BusinessException(400, cve + " 的正则超长(>" + REGEX_MAX_PATTERN + ")");
                if (NESTED_QUANT.matcher(match).find())
                    throw new BusinessException(400, cve + " 的正则含嵌套量词 (x+)+ 形态, 有 ReDoS 风险, 请改写");
                try {
                    java.util.regex.Pattern.compile(match);
                } catch (Exception e) {
                    throw new BusinessException(400, cve + " 的正则无法编译: " + e.getMessage());
                }
            } else if (match.length() > 512) {
                throw new BusinessException(400, cve + " 的 match 超长(>512)");
            }

            Map<String, Object> p = new LinkedHashMap<>();
            p.put("cve", cve);
            String name = str(src.get("name")).trim();
            if (!name.isEmpty()) p.put("name", name);
            p.put("enabled", !Boolean.FALSE.equals(src.get("enabled")));
            String action = str(src.get("action")).trim().toLowerCase();
            if (!action.isEmpty() && !List.of("block", "log", "pass").contains(action))
                throw new BusinessException(400, cve + " action 非法: " + action + " (可选 block/log/pass)");
            p.put("action", action.isEmpty() ? "block" : action);
            String severity = str(src.get("severity")).trim().toLowerCase();
            if (!severity.isEmpty() && !List.of("critical", "high", "medium", "low").contains(severity))
                throw new BusinessException(400, cve + " severity 非法: " + severity + " (可选 critical/high/medium/low)");
            p.put("severity", severity.isEmpty() ? "high" : severity);
            if (src.get("methods") != null) {
                if (!(src.get("methods") instanceof List))
                    throw new BusinessException(400, cve + " methods 必须是数组");
                List<String> ms = new ArrayList<>();
                for (Object mo : (List<Object>) src.get("methods")) {
                    String mm = str(mo).trim().toUpperCase();
                    if (mm.isEmpty()) continue;
                    if (!mm.matches("^[A-Z]{2,10}$"))
                        throw new BusinessException(400, cve + " methods 含非法方法名: " + mm);
                    if (!ms.contains(mm)) ms.add(mm);
                }
                if (!ms.isEmpty()) p.put("methods", ms);
            }
            String uri = str(src.get("uri")).trim();
            if (!uri.isEmpty()) p.put("uri", uri);
            if (src.get("scope") != null) {
                if (!(src.get("scope") instanceof List))
                    throw new BusinessException(400, cve + " scope 必须是数组");
                List<String> sc = new ArrayList<>();
                for (Object so : (List<Object>) src.get("scope")) {
                    String s = str(so).trim().toLowerCase();
                    if (!List.of("uri", "args", "headers", "body").contains(s))
                        throw new BusinessException(400, cve + " scope 非法项: " + s
                                + " (可选 uri/args/headers/body)");
                    if (!sc.contains(s)) sc.add(s);
                }
                if (!sc.isEmpty()) p.put("scope", sc);
            }
            if (src.get("headers") != null) {
                if (!(src.get("headers") instanceof Map))
                    throw new BusinessException(400, cve + " headers 必须是对象 {头名:子串}");
                Map<String, String> hc = new LinkedHashMap<>();
                for (Map.Entry<String, Object> e : ((Map<String, Object>) src.get("headers")).entrySet()) {
                    String hn = e.getKey() == null ? "" : e.getKey().trim().toLowerCase();
                    String hv = str(e.getValue());
                    if (hn.isEmpty() || hv.isEmpty()) continue;
                    if (!hn.matches("^[a-z0-9-]{1,64}$"))
                        throw new BusinessException(400, cve + " headers 含非法头名: " + hn);
                    hc.put(hn, hv);
                }
                if (!hc.isEmpty()) p.put("headers", hc);
            }
            p.put("match", match);
            out.add(p);
        }
        try {
            redis.opsForValue().set(dataKey, om.writeValueAsString(out));
            redis.opsForValue().increment(verKey);
        } catch (BusinessException be) {
            throw be;
        } catch (Exception e) {
            throw new BusinessException(500, "写入" + (regexMode ? "正则" : "CVE") + "补丁失败: " + e.getMessage());
        }
    }

    /** bump 字面量补丁版本号触发引擎热加载 */
    public void bumpCvePatchVersion() {
        redis.opsForValue().increment(CVE_VER_KEY);
    }

    /** bump 正则补丁版本号触发引擎热加载 */
    public void bumpRegexPatchVersion() {
        redis.opsForValue().increment(REGEX_VER_KEY);
    }

    /* ---------- 规则版本管理 ---------- */

    /** 规则版本信息：版本号(单调递增)/规则条数/最近更新时间/规则集来源 */
    public Map<String, Object> rulesVersionInfo() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("version", toLong(redis.opsForValue().get("novawaf:rules:version")));
        int count = 0;
        Object arr = parse(redis.opsForValue().get("novawaf:rules"));
        if (arr instanceof List) count = ((List<?>) arr).size();
        m.put("count", count);
        Map<Object, Object> meta = redis.opsForHash().entries("novawaf:rules:meta");
        m.put("updatedAt", meta.get("updatedAt") == null ? "" : String.valueOf(meta.get("updatedAt")));
        m.put("source", meta.get("source") == null ? "内置规则集(通用攻击特征+CVE定向)" : String.valueOf(meta.get("source")));
        return m;
    }
}
