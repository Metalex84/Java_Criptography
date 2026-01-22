package crypto.asymm;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import java.util.Scanner;

import javax.crypto.Cipher;

/**
 * CIFRADO ASIMÉTRICO CON RSA
 * Esta clase genera un par de claves RSA, cifra un mensaje corto con la pública y lo descifra con la privada.
 * Paso 1: generar un KeyPair RSA (2048 bits) con KeyPairGenerator.
 * Paso 2: mostrar en consola las claves en Base64 para hablar de clave pública/privada.
 * Paso 3: cifrar un mensaje corto con la clave pública y descifrar con la privada utilizando Cipher.getInstance("RSA").
 */

public class RSASimpleDemo {
	private static final String RSA_ALGO = "RSA";
    private static final String RSA_TRANSFORMATION = "RSA/ECB/PKCS1Padding"; // uso docente sencillo [web:29]
    private static final int RSA_KEY_SIZE = 2048; // bits

	/**
	 * 
	 * @throws Exception
	 */
	public static void run() throws Exception {
        Scanner sc = new Scanner(System.in);
        System.out.print("Introduce un mensaje corto a cifrar (RSA): ");
        String mensaje = sc.nextLine();

        // 1. Generar par de claves
        KeyPair keyPair = generarParClaves();
        PublicKey clavePublica = keyPair.getPublic();
        PrivateKey clavePrivada = keyPair.getPrivate();

        // 2. Cifrar con pública
        byte[] cifrado = cifrar(mensaje.getBytes(StandardCharsets.UTF_8), clavePublica);

        // 3. Descifrar con privada
        String descifrado = descifrar(cifrado, clavePrivada);

        // 4. Mostrar resultados
        System.out.println("Clave pública (Base64): " +
                Base64.getEncoder().encodeToString(clavePublica.getEncoded()));
        System.out.println("Clave privada (Base64): " +
                Base64.getEncoder().encodeToString(clavePrivada.getEncoded()));
        System.out.println("Cifrado (Base64):       " +
                Base64.getEncoder().encodeToString(cifrado));
        System.out.println("Descifrado:             " + descifrado);

        // Opcional: Mostrar tamaño máximo de mensaje para debatir la limitación de RSA. [web:29]
        int maxBytes = (RSA_KEY_SIZE / 8) - 11; // aproximado para PKCS1
        System.out.println("Tamaño máximo aproximado de mensaje en bytes para esta clave RSA: " + maxBytes);
    }

	/**
	 * 
	 * @return
	 * @throws Exception
	 */
    public static KeyPair generarParClaves() throws Exception {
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
    public static byte[] cifrar(byte[] datos, PublicKey clavePublica) throws Exception {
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
    public static String descifrar(byte[] datosCifrados, PrivateKey clavePrivada) throws Exception {
        Cipher cipher = Cipher.getInstance(RSA_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, clavePrivada);
        byte[] resultado = cipher.doFinal(datosCifrados);
        return new String(resultado, StandardCharsets.UTF_8);
    }
	
}
