package crypto.hybrid;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;

/**
 * Tests unitarios para HybridEncryptionDemo
 */
class HybridEncryptionDemoTest {

    @Test
    void testGenerarClaveAES() throws Exception {
        SecretKey clave = HybridEncryptionDemo.generarClaveAES();
        
        assertNotNull(clave, "La clave AES no debe ser null");
        assertEquals("AES", clave.getAlgorithm(), "El algoritmo debe ser AES");
        assertNotNull(clave.getEncoded(), "La clave codificada no debe ser null");
    }

    @Test
    void testGenerarIV() {
        byte[] iv = HybridEncryptionDemo.generarIV();
        
        assertNotNull(iv, "El IV no debe ser null");
        assertEquals(12, iv.length, "El IV debe tener 12 bytes para GCM");
    }

    @Test
    void testGenerarParClavesRSA() throws Exception {
        KeyPair parClaves = HybridEncryptionDemo.generarParClavesRSA();
        
        assertNotNull(parClaves, "El par de claves RSA no debe ser null");
        assertNotNull(parClaves.getPublic(), "La clave pública RSA no debe ser null");
        assertNotNull(parClaves.getPrivate(), "La clave privada RSA no debe ser null");
        assertEquals("RSA", parClaves.getPublic().getAlgorithm());
        assertEquals("RSA", parClaves.getPrivate().getAlgorithm());
    }

    @Test
    void testCifradoYDescifradoAES() throws Exception {
        String mensaje = "Mensaje de prueba para AES";
        SecretKey clave = HybridEncryptionDemo.generarClaveAES();
        byte[] iv = HybridEncryptionDemo.generarIV();
        
        byte[] cifrado = HybridEncryptionDemo.cifrarAES(
            mensaje.getBytes(StandardCharsets.UTF_8), 
            clave, 
            iv
        );
        
        assertNotNull(cifrado, "El cifrado AES no debe ser null");
        
        String descifrado = HybridEncryptionDemo.descifrarAES(cifrado, clave, iv);
        
        assertEquals(mensaje, descifrado, 
            "El mensaje descifrado debe coincidir con el original");
    }

    @Test
    void testCifradoYDescifradoRSA() throws Exception {
        byte[] datos = "Datos de prueba".getBytes(StandardCharsets.UTF_8);
        KeyPair parClaves = HybridEncryptionDemo.generarParClavesRSA();
        
        byte[] cifrado = HybridEncryptionDemo.cifrarRSA(datos, parClaves.getPublic());
        
        assertNotNull(cifrado, "El cifrado RSA no debe ser null");
        
        byte[] descifrado = HybridEncryptionDemo.descifrarRSA(cifrado, parClaves.getPrivate());
        
        assertArrayEquals(datos, descifrado, 
            "Los datos descifrados deben coincidir con los originales");
    }

    @Test
    void testFlujoCompletoHibrido() throws Exception {
        String mensajeOriginal = "Este es un mensaje para cifrado híbrido AES+RSA";
        
        // 1. Generar par de claves RSA
        KeyPair parRSA = HybridEncryptionDemo.generarParClavesRSA();
        
        // 2. Generar clave AES e IV
        SecretKey claveAES = HybridEncryptionDemo.generarClaveAES();
        byte[] iv = HybridEncryptionDemo.generarIV();
        
        // 3. Cifrar el mensaje con AES
        byte[] mensajeCifradoAES = HybridEncryptionDemo.cifrarAES(
            mensajeOriginal.getBytes(StandardCharsets.UTF_8), 
            claveAES, 
            iv
        );
        
        // 4. Cifrar la clave AES con RSA
        byte[] claveAESCifrada = HybridEncryptionDemo.cifrarRSA(
            claveAES.getEncoded(), 
            parRSA.getPublic()
        );
        
        // 5. Simular receptor: descifrar clave AES con RSA
        byte[] claveAESDescifrada = HybridEncryptionDemo.descifrarRSA(
            claveAESCifrada, 
            parRSA.getPrivate()
        );
        SecretKey claveAESRecuperada = new SecretKeySpec(claveAESDescifrada, "AES");
        
        // 6. Descifrar mensaje con AES
        String mensajeDescifrado = HybridEncryptionDemo.descifrarAES(
            mensajeCifradoAES, 
            claveAESRecuperada, 
            iv
        );
        
        assertEquals(mensajeOriginal, mensajeDescifrado, 
            "El flujo híbrido completo debe preservar el mensaje original");
    }

    @Test
    void testCifradoHibridoConMensajeLargo() throws Exception {
        // RSA tiene límite de tamaño, pero en híbrido ciframos con AES
        // que no tiene esta limitación
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 1000; i++) {
            sb.append("Este es un mensaje muy largo para probar el cifrado híbrido. ");
        }
        String mensajeLargo = sb.toString();
        
        KeyPair parRSA = HybridEncryptionDemo.generarParClavesRSA();
        SecretKey claveAES = HybridEncryptionDemo.generarClaveAES();
        byte[] iv = HybridEncryptionDemo.generarIV();
        
        // Cifrar mensaje con AES
        byte[] mensajeCifrado = HybridEncryptionDemo.cifrarAES(
            mensajeLargo.getBytes(StandardCharsets.UTF_8), 
            claveAES, 
            iv
        );
        
        // Cifrar clave AES con RSA
        byte[] claveAESCifrada = HybridEncryptionDemo.cifrarRSA(
            claveAES.getEncoded(), 
            parRSA.getPublic()
        );
        
        // Descifrar clave AES
        byte[] claveAESDescifrada = HybridEncryptionDemo.descifrarRSA(
            claveAESCifrada, 
            parRSA.getPrivate()
        );
        SecretKey claveRecuperada = new SecretKeySpec(claveAESDescifrada, "AES");
        
        // Descifrar mensaje
        String mensajeDescifrado = HybridEncryptionDemo.descifrarAES(
            mensajeCifrado, 
            claveRecuperada, 
            iv
        );
        
        assertEquals(mensajeLargo, mensajeDescifrado, 
            "Mensajes largos deben procesarse correctamente en modo híbrido");
    }

    @Test
    void testClaveAESCifradaEsDiferente() throws Exception {
        SecretKey claveAES = HybridEncryptionDemo.generarClaveAES();
        KeyPair parRSA = HybridEncryptionDemo.generarParClavesRSA();
        
        byte[] claveAESCifrada1 = HybridEncryptionDemo.cifrarRSA(
            claveAES.getEncoded(), 
            parRSA.getPublic()
        );
        byte[] claveAESCifrada2 = HybridEncryptionDemo.cifrarRSA(
            claveAES.getEncoded(), 
            parRSA.getPublic()
        );
        
        // Debido al padding aleatorio de RSA, cada cifrado debe ser diferente
        assertFalse(java.util.Arrays.equals(claveAESCifrada1, claveAESCifrada2), 
            "RSA debe producir cifrados diferentes de la misma clave AES");
        
        // Pero ambos deben descifrar a la misma clave
        byte[] desc1 = HybridEncryptionDemo.descifrarRSA(claveAESCifrada1, parRSA.getPrivate());
        byte[] desc2 = HybridEncryptionDemo.descifrarRSA(claveAESCifrada2, parRSA.getPrivate());
        
        assertArrayEquals(desc1, desc2, 
            "Ambas claves cifradas deben descifrar al mismo valor");
        assertArrayEquals(claveAES.getEncoded(), desc1, 
            "La clave descifrada debe coincidir con la original");
    }

    @Test
    void testIntegridadConIVIncorrecto() throws Exception {
        String mensaje = "Mensaje importante";
        SecretKey clave = HybridEncryptionDemo.generarClaveAES();
        byte[] ivCorrecto = HybridEncryptionDemo.generarIV();
        byte[] ivIncorrecto = HybridEncryptionDemo.generarIV();
        
        byte[] cifrado = HybridEncryptionDemo.cifrarAES(
            mensaje.getBytes(StandardCharsets.UTF_8), 
            clave, 
            ivCorrecto
        );
        
        // Descifrar con IV incorrecto debe fallar
        assertThrows(Exception.class, () -> {
            HybridEncryptionDemo.descifrarAES(cifrado, clave, ivIncorrecto);
        }, "Descifrar con IV incorrecto debe lanzar excepción");
    }

    @Test
    void testCaracteresEspecialesEnHibrido() throws Exception {
        String mensajeEspecial = "¡Hola Mundo! 你好 🔐 Símbolos: @#$%^&*()_+{}[]|\\:\";<>?,./";
        
        KeyPair parRSA = HybridEncryptionDemo.generarParClavesRSA();
        SecretKey claveAES = HybridEncryptionDemo.generarClaveAES();
        byte[] iv = HybridEncryptionDemo.generarIV();
        
        // Cifrado completo híbrido
        byte[] mensajeCifrado = HybridEncryptionDemo.cifrarAES(
            mensajeEspecial.getBytes(StandardCharsets.UTF_8), 
            claveAES, 
            iv
        );
        byte[] claveAESCifrada = HybridEncryptionDemo.cifrarRSA(
            claveAES.getEncoded(), 
            parRSA.getPublic()
        );
        
        // Descifrado
        byte[] claveAESDesc = HybridEncryptionDemo.descifrarRSA(
            claveAESCifrada, 
            parRSA.getPrivate()
        );
        SecretKey claveRecup = new SecretKeySpec(claveAESDesc, "AES");
        String mensajeDesc = HybridEncryptionDemo.descifrarAES(
            mensajeCifrado, 
            claveRecup, 
            iv
        );
        
        assertEquals(mensajeEspecial, mensajeDesc, 
            "Caracteres especiales deben preservarse en cifrado híbrido");
    }

    @Test
    void testMultiplesClavesDiferentes() throws Exception {
        String mensaje = "Mensaje de prueba";
        KeyPair parRSA = HybridEncryptionDemo.generarParClavesRSA();
        byte[] iv = HybridEncryptionDemo.generarIV();
        
        // Generar dos claves AES diferentes
        SecretKey clave1 = HybridEncryptionDemo.generarClaveAES();
        SecretKey clave2 = HybridEncryptionDemo.generarClaveAES();
        
        // Cifrar con ambas claves
        byte[] cifrado1 = HybridEncryptionDemo.cifrarAES(
            mensaje.getBytes(StandardCharsets.UTF_8), 
            clave1, 
            iv
        );
        byte[] cifrado2 = HybridEncryptionDemo.cifrarAES(
            mensaje.getBytes(StandardCharsets.UTF_8), 
            clave2, 
            iv
        );
        
        // Los cifrados deben ser diferentes
        assertFalse(java.util.Arrays.equals(cifrado1, cifrado2), 
            "Claves AES diferentes deben producir cifrados diferentes");
        
        // Cada uno debe descifrar correctamente con su clave
        String desc1 = HybridEncryptionDemo.descifrarAES(cifrado1, clave1, iv);
        String desc2 = HybridEncryptionDemo.descifrarAES(cifrado2, clave2, iv);
        
        assertEquals(mensaje, desc1);
        assertEquals(mensaje, desc2);
    }
}
