package crypto.symm;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Tests unitarios para AESSimpleDemo
 */
class AESSimpleDemoTest {

    @Test
    void testGenerarClaveAES() throws Exception {
        SecretKey clave = AESSimpleDemo.generarClaveAES();
        
        assertNotNull(clave, "La clave no debe ser null");
        assertEquals("AES", clave.getAlgorithm(), "El algoritmo debe ser AES");
        assertEquals(16, clave.getEncoded().length, "La clave debe tener 128 bits (16 bytes)");
    }

    @Test
    void testGenerarIV() {
        byte[] iv = AESSimpleDemo.generarIV();
        
        assertNotNull(iv, "El IV no debe ser null");
        assertEquals(12, iv.length, "El IV debe tener 12 bytes (96 bits para GCM)");
    }

    @Test
    void testCifradoYDescifradoExitoso() throws Exception {
        String mensajeOriginal = "Hola Mundo desde AES-GCM";
        SecretKey clave = AESSimpleDemo.generarClaveAES();
        byte[] iv = AESSimpleDemo.generarIV();
        
        // Cifrar
        byte[] cifrado = AESSimpleDemo.cifrar(
            mensajeOriginal.getBytes(StandardCharsets.UTF_8), 
            clave, 
            iv
        );
        
        assertNotNull(cifrado, "El texto cifrado no debe ser null");
        assertFalse(Arrays.equals(
            mensajeOriginal.getBytes(StandardCharsets.UTF_8), 
            cifrado
        ), "El texto cifrado debe ser diferente del original");
        
        // Descifrar
        String descifrado = AESSimpleDemo.descifrar(cifrado, clave, iv);
        
        assertEquals(mensajeOriginal, descifrado, "El texto descifrado debe coincidir con el original");
    }

    @Test
    void testCifradoConDiferentesIVProduceDiferentesCifrados() throws Exception {
        String mensaje = "Mensaje de prueba";
        SecretKey clave = AESSimpleDemo.generarClaveAES();
        byte[] iv1 = AESSimpleDemo.generarIV();
        byte[] iv2 = AESSimpleDemo.generarIV();
        
        byte[] cifrado1 = AESSimpleDemo.cifrar(
            mensaje.getBytes(StandardCharsets.UTF_8), 
            clave, 
            iv1
        );
        byte[] cifrado2 = AESSimpleDemo.cifrar(
            mensaje.getBytes(StandardCharsets.UTF_8), 
            clave, 
            iv2
        );
        
        assertFalse(Arrays.equals(cifrado1, cifrado2), 
            "IVs diferentes deben producir cifrados diferentes");
    }

    @Test
    void testDescifradoConIVIncorrecto() throws Exception {
        String mensaje = "Mensaje secreto";
        SecretKey clave = AESSimpleDemo.generarClaveAES();
        byte[] ivCorrecto = AESSimpleDemo.generarIV();
        byte[] ivIncorrecto = AESSimpleDemo.generarIV();
        
        byte[] cifrado = AESSimpleDemo.cifrar(
            mensaje.getBytes(StandardCharsets.UTF_8), 
            clave, 
            ivCorrecto
        );
        
        // Intentar descifrar con IV incorrecto debe fallar
        assertThrows(Exception.class, () -> {
            AESSimpleDemo.descifrar(cifrado, clave, ivIncorrecto);
        }, "Descifrar con IV incorrecto debe lanzar excepción");
    }

    @Test
    void testIntegridadMensajeLargo() throws Exception {
        String mensajeLargo = "Este es un mensaje mucho más largo para probar que AES-GCM " +
                              "funciona correctamente con textos de mayor tamaño. " +
                              "Lorem ipsum dolor sit amet, consectetur adipiscing elit. " +
                              "Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.";
        
        SecretKey clave = AESSimpleDemo.generarClaveAES();
        byte[] iv = AESSimpleDemo.generarIV();
        
        byte[] cifrado = AESSimpleDemo.cifrar(
            mensajeLargo.getBytes(StandardCharsets.UTF_8), 
            clave, 
            iv
        );
        String descifrado = AESSimpleDemo.descifrar(cifrado, clave, iv);
        
        assertEquals(mensajeLargo, descifrado, 
            "Mensajes largos deben cifrarse y descifrarse correctamente");
    }

    @Test
    void testMensajeVacio() throws Exception {
        String mensajeVacio = "";
        SecretKey clave = AESSimpleDemo.generarClaveAES();
        byte[] iv = AESSimpleDemo.generarIV();
        
        byte[] cifrado = AESSimpleDemo.cifrar(
            mensajeVacio.getBytes(StandardCharsets.UTF_8), 
            clave, 
            iv
        );
        String descifrado = AESSimpleDemo.descifrar(cifrado, clave, iv);
        
        assertEquals(mensajeVacio, descifrado, 
            "Mensajes vacíos deben procesarse correctamente");
    }

    @Test
    void testCaracteresEspeciales() throws Exception {
        String mensajeEspecial = "¡Hola! ¿Cómo estás? 你好 🔒 Emoji & símbolos: @#$%^&*()";
        SecretKey clave = AESSimpleDemo.generarClaveAES();
        byte[] iv = AESSimpleDemo.generarIV();
        
        byte[] cifrado = AESSimpleDemo.cifrar(
            mensajeEspecial.getBytes(StandardCharsets.UTF_8), 
            clave, 
            iv
        );
        String descifrado = AESSimpleDemo.descifrar(cifrado, clave, iv);
        
        assertEquals(mensajeEspecial, descifrado, 
            "Caracteres especiales deben preservarse");
    }
}
