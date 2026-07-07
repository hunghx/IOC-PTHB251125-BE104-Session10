import java.security.*;
import java.util.Base64;
import java.nio.file.Files;
import java.nio.file.Paths;

public class KeyGen {
    public static void main(String[] args) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        
        String privateKey = "-----BEGIN PRIVATE KEY-----\n" + 
            Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(pair.getPrivate().getEncoded()) + 
            "\n-----END PRIVATE KEY-----\n";
            
        String publicKey = "-----BEGIN PUBLIC KEY-----\n" + 
            Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(pair.getPublic().getEncoded()) + 
            "\n-----END PUBLIC KEY-----\n";
            
        Files.write(Paths.get("private_key.pem"), privateKey.getBytes());
        Files.write(Paths.get("public_key.pem"), publicKey.getBytes());
    }
}
