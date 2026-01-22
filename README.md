# Taller de Criptografía en Java

Proyecto Maven educativo que demuestra la implementación de diferentes técnicas de cifrado utilizando la API estándar de Java (JCA/JCE).

## 📋 Descripción

Este proyecto implementa tres tipos de cifrado:

- **Cifrado Simétrico (AES-GCM)**: Utiliza una única clave secreta para cifrar y descifrar datos
- **Cifrado Asimétrico (RSA)**: Usa un par de claves (pública/privada) para el cifrado
- **Cifrado Híbrido (AES + RSA)**: Combina la eficiencia de AES con la seguridad del intercambio de claves RSA

## 🛠️ Tecnologías

- **Java 17**
- **Maven 3.x**
- **JUnit 5** (para testing)
- **JCA/JCE** (Java Cryptography Architecture/Extension)

## 📁 Estructura del Proyecto

```
Cripto_Java/
├── src/
│   ├── main/
│   │   └── java/
│   │       ├── app/
│   │       │   └── Main.java                      # Menú interactivo principal
│   │       └── crypto/
│   │           ├── symm/
│   │           │   └── AESSimpleDemo.java        # Cifrado simétrico AES
│   │           ├── asymm/
│   │           │   └── RSASimpleDemo.java        # Cifrado asimétrico RSA
│   │           └── hybrid/
│   │               └── HybridEncryptionDemo.java # Cifrado híbrido
│   └── test/
│       └── java/
│           └── crypto/
│               ├── symm/
│               │   └── AESSimpleDemoTest.java
│               ├── asymm/
│               │   └── RSASimpleDemoTest.java
│               └── hybrid/
│                   └── HybridEncryptionDemoTest.java
├── pom.xml
└── README.md
```

## 🚀 Compilación y Ejecución

### Compilar el proyecto
```bash
mvn clean compile
```

### Ejecutar tests
```bash
mvn test
```

### Ejecutar la aplicación interactiva
```bash
mvn exec:java
```

### Generar JAR ejecutable
```bash
mvn package
java -jar target/taller-cripto-java-1.0-SNAPSHOT.jar
```

## 🔐 Características de Cada Módulo

### 1. Cifrado Simétrico (AES)
- **Algoritmo**: AES-128 con modo GCM (Galois/Counter Mode)
- **Características**:
  - Clave de 128 bits
  - IV (Initialization Vector) de 96 bits
  - Autenticación integrada (AEAD)
  - Sin padding necesario

**Ejemplo de uso:**
```java
SecretKey clave = AESSimpleDemo.generarClaveAES();
byte[] iv = AESSimpleDemo.generarIV();
byte[] cifrado = AESSimpleDemo.cifrar(mensaje.getBytes(), clave, iv);
String descifrado = AESSimpleDemo.descifrar(cifrado, clave, iv);
```

### 2. Cifrado Asimétrico (RSA)
- **Algoritmo**: RSA-2048 con padding PKCS1
- **Características**:
  - Claves de 2048 bits
  - Límite de mensaje: ~245 bytes
  - Padding aleatorio (cada cifrado es único)

**Ejemplo de uso:**
```java
KeyPair parClaves = RSASimpleDemo.generarParClaves();
byte[] cifrado = RSASimpleDemo.cifrar(mensaje.getBytes(), parClaves.getPublic());
String descifrado = RSASimpleDemo.descifrar(cifrado, parClaves.getPrivate());
```

### 3. Cifrado Híbrido (AES + RSA)
- **Combina**: Eficiencia de AES con seguridad de intercambio de claves RSA
- **Proceso**:
  1. Genera clave AES aleatoria
  2. Cifra el mensaje con AES
  3. Cifra la clave AES con RSA (clave pública)
  4. Transmite: mensaje cifrado + clave AES cifrada
  5. Descifra: primero la clave AES (con clave privada RSA), luego el mensaje

**Ventaja**: Permite cifrar mensajes de cualquier tamaño manteniendo la seguridad del intercambio de claves.

## ✅ Cobertura de Tests

El proyecto incluye **28 tests unitarios** que verifican:

- ✅ Generación correcta de claves
- ✅ Cifrado/descifrado exitoso
- ✅ Integridad de datos
- ✅ Manejo de errores (claves incorrectas, IVs erróneos)
- ✅ Límites de tamaño de mensaje
- ✅ Caracteres especiales y Unicode
- ✅ Diferentes tamaños de mensaje

**Ejecutar tests:**
```bash
mvn test
```

## 📚 Conceptos Clave

### ¿Por qué cifrado híbrido?
- **RSA** es seguro pero lento y tiene límite de tamaño
- **AES** es rápido y puede cifrar cualquier tamaño, pero requiere compartir la clave de forma segura
- **Híbrido** usa RSA solo para compartir la clave AES, obteniendo lo mejor de ambos

### Seguridad
- **AES-GCM**: Proporciona confidencialidad + autenticación
- **RSA-2048**: Considerado seguro hasta 2030 según NIST
- **IV aleatorio**: Cada cifrado es único, incluso con el mismo mensaje

## 🎓 Propósito Educativo

Este proyecto está diseñado para:
- Aprender los fundamentos de criptografía en Java
- Entender las diferencias entre cifrado simétrico y asimétrico
- Practicar con la API JCA/JCE estándar de Java
- Implementar mejores prácticas de seguridad

## ⚠️ Advertencia

Este código tiene **fines educativos**. Para aplicaciones en producción:
- Usa librerías especializadas como Bouncy Castle o Tink
- Implementa gestión segura de claves (HSM, key vaults)
- Considera certificados y PKI para RSA
- Añade manejo de errores robusto
- Realiza auditorías de seguridad

## 📄 Licencia

Proyecto educativo de código abierto.

## 👨‍💻 Autor

Proyecto desarrollado como material didáctico para el taller de criptografía en Java.
