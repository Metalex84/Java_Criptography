package app;

import java.util.Scanner;

import crypto.asymm.RSASimpleDemo;
import crypto.hybrid.HybridEncryptionDemo;
import crypto.symm.AESSimpleDemo;

public class Main {
    public static void main(String[] args) {
		try (Scanner sc = new Scanner(System.in)) {
			while (true) {
				System.out.println("=== Taller Criptografía en Java ===");
				System.out.println("1. Cifrado simétrico (AES)");
				System.out.println("2. Cifrado asimétrico (RSA)");
				System.out.println("3. Cifrado híbrido (AES + RSA)");
				System.out.println("0. Salir");
				System.out.print("Elige opción: ");

				String opcion = sc.nextLine();

				try {
					switch (opcion) {
						case "1" -> AESSimpleDemo.run();
						case "2" -> RSASimpleDemo.run();
						case "3" -> HybridEncryptionDemo.run();
						case "0" -> {
										System.out.println("Saliendo...");
										return;
									}
						default -> System.out.println("Opción no válida.");
					}
				} catch (Exception e) {
					System.err.println(e.getLocalizedMessage());
				}
				System.out.println();
			}
		}
    }
}