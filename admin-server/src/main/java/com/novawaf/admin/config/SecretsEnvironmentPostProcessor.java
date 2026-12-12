package com.novawaf.admin.config;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/** 在配置绑定前解密本机密钥，只注入 Spring Environment，不写进程环境。 */
public final class SecretsEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {
    private static final String DEFAULT_SECRETS_FILE = "/etc/novawaf/novawaf.secrets.enc";
    private static final String DEFAULT_MACHINE_ID_FILE = "/etc/machine-id";
    private static final byte[] SALT = "novawaf/secrets/v1".getBytes(StandardCharsets.US_ASCII);
    private static final int ITERATIONS = 100_000;

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        String configured = System.getProperty("novawaf.secrets.file",
                System.getenv().getOrDefault("NOVA_SECRETS_FILE", DEFAULT_SECRETS_FILE));
        Path secretsFile = Path.of(configured);
        if (!Files.isRegularFile(secretsFile)) {
            return;
        }
        String machineIdFile = System.getProperty("novawaf.machine-id-file",
                System.getenv().getOrDefault("NOVA_MACHINE_ID_FILE", DEFAULT_MACHINE_ID_FILE));
        try {
            Map<String, Object> values = new LinkedHashMap<>(decrypt(secretsFile, Path.of(machineIdFile)));
            environment.getPropertySources().addFirst(new MapPropertySource("novaEncryptedSecrets", values));
        } catch (IOException | GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("无法解密密钥文件 " + secretsFile + "，请检查机器指纹与密文完整性", e);
        }
    }

    static Map<String, String> decrypt(Path secretsFile, Path machineIdFile)
            throws IOException, GeneralSecurityException {
        String machineId = Files.readString(machineIdFile, StandardCharsets.US_ASCII).trim();
        if (machineId.isEmpty()) {
            throw new GeneralSecurityException("机器指纹为空");
        }
        PBEKeySpec spec = new PBEKeySpec(machineId.toCharArray(), SALT, ITERATIONS, 256);
        byte[] key;
        try {
            key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }

        Map<String, String> values = new LinkedHashMap<>();
        for (String raw : Files.readAllLines(secretsFile, StandardCharsets.UTF_8)) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            int separator = line.indexOf('=');
            if (separator <= 0) {
                throw new GeneralSecurityException("密文字段格式错误");
            }
            String name = line.substring(0, separator);
            String[] parts = line.substring(separator + 1).split(":", 3);
            if (parts.length != 3 || !"v1".equals(parts[0])) {
                throw new GeneralSecurityException("密文格式或版本不受支持");
            }
            byte[] nonce = Base64.getDecoder().decode(parts[1]);
            byte[] ciphertext = Base64.getDecoder().decode(parts[2]);
            if (nonce.length != 12 || ciphertext.length < 16) {
                throw new GeneralSecurityException("密文参数长度错误");
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(name.getBytes(StandardCharsets.US_ASCII));
            values.put(name, new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8));
        }
        return values;
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }
}
