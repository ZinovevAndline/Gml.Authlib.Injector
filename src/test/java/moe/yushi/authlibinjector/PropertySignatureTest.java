package moe.yushi.authlibinjector;

import static org.junit.jupiter.api.Assertions.*;
import static moe.yushi.authlibinjector.transform.support.YggdrasilKeyTransformUnit.*;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import org.junit.jupiter.api.Test;

public class PropertySignatureTest {
    public static class Property {
        private final String text;
        private final String signature;
        Property(String text, String signature) {
            this.text = text;
            this.signature = signature;
        }
        public String value() { return text; }
        public String signature() { return signature; }
    }

    @Test
    public void verifiesBothMetadataSpellingsAndRejectsInvalidProperties() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        java.security.KeyPair pair = generator.generateKeyPair();
        String pem = "-----BEGIN PUBLIC KEY-----" +
            Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()) + "-----END PUBLIC KEY-----";
        String value = "dGVzdA==";
        Signature signer = Signature.getInstance("SHA1withRSA");
        signer.initSign(pair.getPrivate());
        signer.update(value.getBytes(StandardCharsets.UTF_8));
        String signature = Base64.getEncoder().encodeToString(signer.sign());
        for (String name : new String[] {"signaturePublickey", "signaturePublicKey"}) {
            PublicKey key = APIMetadata.parse("https://example.org/", "{\"" + name + "\":\"" + pem + "\"}")
                .getDecodedPublickey().get();
            PUBLIC_KEYS.add(key);
            try {
                assertTrue(verifyPropertySignature(new Property(value, signature)));
                assertFalse(verifyPropertySignature(new Property("changed", signature)));
                assertFalse(verifyPropertySignature(new Property(value, null)));
                assertFalse(verifyPropertySignature(new Property(value, "!!!")));
                assertFalse(verifyPropertySignature(new Property(value, "AA==")));
            } finally {
                PUBLIC_KEYS.remove(key);
            }
        }
        assertFalse(verifyPropertySignature(new Property(value, signature)));
    }
}
