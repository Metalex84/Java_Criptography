package crypto.symm;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Scanner;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * CIFRADO SIMÉTRICO CON AES
 * Esta clase muestra cómo generar una clave AES, cifrar y descifrar un texto de la consola usando AES‑GCM.
 * - Paso 1: generar una clave AES con KeyGenerator (128 o 256 bits).
 * - Paso 2: usar Cipher con modo AES/CBC/PKCS5Padding o AES/GCM/NoPadding y un IV aleatorio.
 * - Paso 3: pedir al usuario un texto, cifrarlo y mostrar el resultado en Base64, luego descifrar y mostrar el original.
 */

public class AESSimpleDemo {

	// Parámetros de AES-GCM
	private static final String AES_ALGO = "AES";
	private static final String AES_TRANSFORMATION = "AES/GCM/NoPadding";
	private static final int AES_KEY_SIZE = 128; // bits
	private static final int GCM_TAG_LENGTH = 128; // bits
	private static final int IV_LENGTH_BYTES = 12; // 96 bits, recomendado para GCM

	
	/**
	 * 
	 * @throws Exception
	 */
	public static void run() throws Exception {
		Scanner sc = new Scanner(System.in);
		System.out.println("Introduce un mensaje a cifrar (AES): ");
		String mensaje = sc.nextLine();

		// 1. Generar clave simétrica
		SecretKey clave = generarClaveAES();

		// 2. Generar IV aleatorio
		byte[] iv = generarIV();

		// 3. Cifrar
		byte[] cifrado = cifrar(mensaje.getBytes(StandardCharsets.UTF_8), clave, iv);

		// 4. Descrifrar
		String descifrado = descifrar(cifrado, clave, iv);

		// 5. Mostrar resultados
		System.out.println("Clave AES (Base64): " + Base64.getEncoder().encodeToString(clave.getEncoded()));
		System.out.println("IV (Base64):        " + Base64.getEncoder().encodeToString(iv));
        System.out.println("Cifrado (Base64):   " + Base64.getEncoder().encodeToString(cifrado));
        System.out.println("Descifrado:         " + descifrado);
	}


	/**
	 * 
	 * @return
	 * @throws Exception
	 */
	public static SecretKey generarClaveAES() throws Exception {
		KeyGenerator keyGen = KeyGenerator.getInstance(AES_ALGO);
		keyGen.init(AES_KEY_SIZE);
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
	public static byte[] cifrar(byte[] datos, SecretKey clave, byte[] iv) throws Exception {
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
	public static String descifrar(byte[] datosCifrados, SecretKey clave, byte[] iv) throws Exception {
		Cipher cipher = Cipher.getInstance(AES_TRANSFORMATION);
		GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
		cipher.init(Cipher.DECRYPT_MODE, clave, spec);
		byte[] resultado = cipher.doFinal(datosCifrados);
		return new String(resultado, StandardCharsets.UTF_8);
	}
	
}