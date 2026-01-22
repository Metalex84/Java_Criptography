package crypto.hybrid;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Scanner;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * CIFRADO HÍBRIDO (AES + RSA)
 * Esta clase junta ambas ideas: cifra un mensaje con AES y luego cifra la clave AES con RSA.
 * Paso 1: generar una clave AES y cifrar un mensaje.
 * Paso 2: cifrar la clave AES con la clave pública RSA.
 * Paso 3: simular el receptor: descifrar primero la clave AES con la privada RSA y luego el mensaje con esa clave.
 */

public class HybridEncryptionDemo {
	private static final String AES_ALGO = "AES";
    private static final String AES_TRANSFORMATION = "AES/GCM/NoPadding";
    //private static final int AES_KEY_SIZE = 128;
    private static final int GCM_TAG_LENGTH = 128;
    private static final int IV_LENGTH_BYTES = 12;

    private static final String RSA_ALGO = "RSA";
    private static final String RSA_TRANSFORMATION = "RSA/ECB/PKCS1Padding";
    private static final int RSA_KEY_SIZE = 2048;


	/**
	 * 
	 * @throws Exception
	 */
    public static void run() throws Exception {
        Scanner sc = new Scanner(System.in);
        System.out.print("Introduce un mensaje a cifrar (híbrido AES+RSA): ");
        String mensaje = sc.nextLine();

        // 1. Generar par de claves RSA (receptor)
        KeyPair parRSA = generarParClavesRSA();
        PublicKey clavePublica = parRSA.getPublic();
        PrivateKey clavePrivada = parRSA.getPrivate();

        // 2. Generar clave AES e IV
        SecretKey claveAES = generarClaveAES();
        byte[] iv = generarIV();

        // 3. Cifrar el mensaje con AES
        byte[] cifradoAES = cifrarAES(mensaje.getBytes(StandardCharsets.UTF_8), claveAES, iv);

        // 4. Cifrar la clave AES con la clave pública RSA
        byte[] claveAESCifrada = cifrarRSA(claveAES.getEncoded(), clavePublica);

        // 5. "Envío" al receptor: cifradoAES, iv, claveAESCifrada

        // 6. Receptor: descifra la clave AES con su clave privada RSA
        byte[] claveAESDescifradaBytes = descifrarRSA(claveAESCifrada, clavePrivada);
        SecretKey claveAESDescifrada = new javax.crypto.spec.SecretKeySpec(
                claveAESDescifradaBytes, AES_ALGO);

        // 7. Receptor: descifra el mensaje con AES
        String mensajeDescifrado = descifrarAES(cifradoAES, claveAESDescifrada, iv);

        // 8. Mostrar resultados
        System.out.println("Clave pública RSA (Base64): " +
                Base64.getEncoder().encodeToString(clavePublica.getEncoded()));
        System.out.println("Clave privada RSA (Base64): " +
                Base64.getEncoder().encodeToString(clavePrivada.getEncoded()));
        System.out.println("Clave AES original (Base64): " +
                Base64.getEncoder().encodeToString(claveAES.getEncoded()));
        System.out.println("Clave AES cifrada con RSA (Base64): " +
                Base64.getEncoder().encodeToString(claveAESCifrada));
        System.out.println("IV (Base64): " +
                Base64.getEncoder().encodeToString(iv));
        System.out.println("Mensaje cifrado con AES (Base64): " +
                Base64.getEncoder().encodeToString(cifradoAES));
        System.out.println("Mensaje descifrado final: " + mensajeDescifrado);
    }

    // --- AES helpers ---

	/**
	 * 
	 * @return
	 * @throws Exception
	 */
    public static SecretKey generarClaveAES() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance(AES_ALGO);
        return keyGen.generateKey();
    }

	/**
	 * 
	 * @return
	 */
    public static byte[] generarIV() {
        byte[] iv = new byte[IV_LENGTH_BYTES];
        new SecureRandom().nextBytes(iv);
        return iv;
    }

	/**
	 * 
	 * @param datos
	 * @param clave
	 * @param iv
	 * @return
	 * @throws Exception
	 */
    public static byte[] cifrarAES(byte[] datos, SecretKey clave, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance(AES_TRANSFORMATION);
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.ENCRYPT_MODE, clave, spec);
        return cipher.doFinal(datos);
    }

	/**
	 * 
	 * @param datosCifrados
	 * @param clave
	 * @param iv
	 * @return
	 * @throws Exception
	 */
    public static String descifrarAES(byte[] datosCifrados, SecretKey clave, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance(AES_TRANSFORMATION);
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.DECRYPT_MODE, clave, spec);
        byte[] resultado = cipher.doFinal(datosCifrados);
        return new String(resultado, StandardCharsets.UTF_8);
    }

    // --- RSA helpers ---

	/**
	 * 
	 * @return
	 * @throws Exception
	 */
    public static KeyPair generarParClavesRSA() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(RSA_ALGO);
        kpg.initialize(RSA_KEY_SIZE);
        return kpg.generateKeyPair();
    }

	/**
	 * 
	 * @param datos
	 * @param clavePublica
	 * @return
	 * @throws Exception
	 */
    public static byte[] cifrarRSA(byte[] datos, PublicKey clavePublica) throws Exception {
        Cipher cipher = Cipher.getInstance(RSA_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, clavePublica);
        return cipher.doFinal(datos);
    }

	/**
	 * 
	 * @param datosCifrados
	 * @param clavePrivada
	 * @return
	 * @throws Exception
	 */
    public static byte[] descifrarRSA(byte[] datosCifrados, PrivateKey clavePrivada) throws Exception {
        Cipher cipher = Cipher.getInstance(RSA_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, clavePrivada);
        return cipher.doFinal(datosCifrados);
    }
	
}
