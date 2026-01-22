package crypto.asymm;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Tests unitarios para RSASimpleDemo
 */
class RSASimpleDemoTest {

    @Test
    void testGenerarParClaves() throws Exception {
        KeyPair parClaves = RSASimpleDemo.generarParClaves();
        
        assertNotNull(parClaves, "El par de claves no debe ser null");
        assertNotNull(parClaves.getPublic(), "La clave pública no debe ser null");
        assertNotNull(parClaves.getPrivate(), "La clave privada no debe ser null");
        assertEquals("RSA", parClaves.getPublic().getAlgorithm(), 
            "El algoritmo de la clave pública debe ser RSA");
        assertEquals("RSA", parClaves.getPrivate().getAlgorithm(), 
            "El algoritmo de la clave privada debe ser RSA");
    }

    @Test
    void testTamañoClaveRSA() throws Exception {
        KeyPair parClaves = RSASimpleDemo.generarParClaves();
        
        // RSA de 2048 bits: la clave pública codificada suele tener ~294 bytes
        // y la privada ~1218 bytes (aproximado, incluye formato/metadata)
        assertTrue(parClaves.getPublic().getEncoded().length > 250, 
            "La clave pública debe tener tamaño razonable para 2048 bits");
        assertTrue(parClaves.getPrivate().getEncoded().length > 1000, 
            "La clave privada debe tener tamaño razonable para 2048 bits");
    }

    @Test
    void testCifradoYDescifradoExitoso() throws Exception {
        String mensajeOriginal = "Hola RSA!";
        KeyPair parClaves = RSASimpleDemo.generarParClaves();
        
        // Cifrar con clave pública
        byte[] cifrado = RSASimpleDemo.cifrar(
            mensajeOriginal.getBytes(StandardCharsets.UTF_8), 
            parClaves.getPublic()
        );
        
        assertNotNull(cifrado, "El texto cifrado no debe ser null");
        assertTrue(cifrado.length > 0, "El texto cifrado debe tener contenido");
        
        // Descifrar con clave privada
        String descifrado = RSASimpleDemo.descifrar(cifrado, parClaves.getPrivate());
        
        assertEquals(mensajeOriginal, descifrado, 
            "El texto descifrado debe coincidir con el original");
    }

    @Test
    void testMensajesCortosConRSA() throws Exception {
        String[] mensajes = {
            "A",
            "Hola",
            "Este es un mensaje más largo pero aún corto para RSA",
            "123456789"
        };
        
        for (String mensaje : mensajes) {
            KeyPair parClaves = RSASimpleDemo.generarParClaves();
            byte[] cifrado = RSASimpleDemo.cifrar(
                mensaje.getBytes(StandardCharsets.UTF_8), 
                parClaves.getPublic()
            );
            String descifrado = RSASimpleDemo.descifrar(cifrado, parClaves.getPrivate());
            
            assertEquals(mensaje, descifrado, 
                "El mensaje '" + mensaje + "' debe cifrarse y descifrarse correctamente");
        }
    }

    @Test
    void testCifradoProduceDiferentesResultados() throws Exception {
        // RSA con PKCS1Padding añade aleatoriedad, por lo que el mismo mensaje
        // cifrado dos veces produce resultados diferentes
        String mensaje = "Mensaje de prueba";
        KeyPair parClaves = RSASimpleDemo.generarParClaves();
        
        byte[] cifrado1 = RSASimpleDemo.cifrar(
            mensaje.getBytes(StandardCharsets.UTF_8), 
            parClaves.getPublic()
        );
        byte[] cifrado2 = RSASimpleDemo.cifrar(
            mensaje.getBytes(StandardCharsets.UTF_8), 
            parClaves.getPublic()
        );
        
        // Los cifrados deben ser diferentes debido al padding aleatorio
        assertFalse(java.util.Arrays.equals(cifrado1, cifrado2), 
            "RSA con PKCS1Padding debe producir cifrados diferentes para el mismo mensaje");
        
        // Pero ambos deben descifrar al mismo mensaje original
        String descifrado1 = RSASimpleDemo.descifrar(cifrado1, parClaves.getPrivate());
        String descifrado2 = RSASimpleDemo.descifrar(cifrado2, parClaves.getPrivate());
        
        assertEquals(mensaje, descifrado1, "Primera cifrada debe descifrar correctamente");
        assertEquals(mensaje, descifrado2, "Segunda cifrada debe descifrar correctamente");
    }

    @Test
    void testDescifrarConClaveIncorrecta() throws Exception {
        String mensaje = "Mensaje secreto";
        KeyPair parClaves1 = RSASimpleDemo.generarParClaves();
        KeyPair parClaves2 = RSASimpleDemo.generarParClaves();
        
        // Cifrar con la clave pública del par 1
        byte[] cifrado = RSASimpleDemo.cifrar(
            mensaje.getBytes(StandardCharsets.UTF_8), 
            parClaves1.getPublic()
        );
        
        // Intentar descifrar con la clave privada del par 2 (incorrecta)
        assertThrows(Exception.class, () -> {
            RSASimpleDemo.descifrar(cifrado, parClaves2.getPrivate());
        }, "Descifrar con clave privada incorrecta debe lanzar excepción");
    }

    @Test
    void testLimiteTamañoMensaje() throws Exception {
        KeyPair parClaves = RSASimpleDemo.generarParClaves();
        
        // RSA 2048 bits con PKCS1Padding puede cifrar máximo (2048/8) - 11 = 245 bytes
        int maxBytes = (2048 / 8) - 11;
        
        // Crear un mensaje justo en el límite
        byte[] mensajeEnLimite = new byte[maxBytes];
        for (int i = 0; i < maxBytes; i++) {
            mensajeEnLimite[i] = (byte) ('A' + (i % 26));
        }
        
        // Este mensaje debe poder cifrarse
        assertDoesNotThrow(() -> {
            byte[] cifrado = RSASimpleDemo.cifrar(mensajeEnLimite, parClaves.getPublic());
            assertNotNull(cifrado, "Mensaje en el límite debe cifrarse");
        }, "Mensaje de tamaño límite debe cifrarse sin error");
        
        // Crear un mensaje que excede el límite
        byte[] mensajeMuyGrande = new byte[maxBytes + 1];
        java.util.Arrays.fill(mensajeMuyGrande, (byte) 'X');
        
        // Este mensaje debe fallar
        assertThrows(Exception.class, () -> {
            RSASimpleDemo.cifrar(mensajeMuyGrande, parClaves.getPublic());
        }, "Mensaje que excede el límite debe lanzar excepción");
    }

    @Test
    void testCaracteresEspecialesEnRSA() throws Exception {
        String mensajeEspecial = "¡Hola! ¿Qué tal? Símbolos: @#$% 你好";
        KeyPair parClaves = RSASimpleDemo.generarParClaves();
        
        byte[] cifrado = RSASimpleDemo.cifrar(
            mensajeEspecial.getBytes(StandardCharsets.UTF_8), 
            parClaves.getPublic()
        );
        String descifrado = RSASimpleDemo.descifrar(cifrado, parClaves.getPrivate());
        
        assertEquals(mensajeEspecial, descifrado, 
            "Caracteres especiales deben preservarse en RSA");
    }

    @Test
    void testClavesGeneradasSonDiferentes() throws Exception {
        KeyPair par1 = RSASimpleDemo.generarParClaves();
        KeyPair par2 = RSASimpleDemo.generarParClaves();
        
        // Las claves generadas deben ser diferentes
        assertFalse(java.util.Arrays.equals(
            par1.getPublic().getEncoded(), 
            par2.getPublic().getEncoded()
        ), "Cada generación debe producir claves públicas diferentes");
        
        assertFalse(java.util.Arrays.equals(
            par1.getPrivate().getEncoded(), 
            par2.getPrivate().getEncoded()
        ), "Cada generación debe producir claves privadas diferentes");
    }
}
