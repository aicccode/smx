

# SMX · Implementación Multilingüe de Algoritmos Criptográficos Nacionales (SM2 / SM3 / SM4 / SM9)

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE) [![Stars](https://img.shields.io/github/stars/aicccode/smx)](https://github.com/aicccode/smx/stargazers) [![Languages](https://img.shields.io/badge/languages-9-blue)](#implementaciones-por-lenguaje) [![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](#por-qu%C3%A9-smx) [![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/aicccode/smx/pulls)

[中文](README.md) | [English](README.en-US.md) | Español

Basado completamente en los estándares de algoritmos criptográficos comerciales publicados por la Administración Estatal de Criptografía, esta implementación logra la aplicación integral de los algoritmos criptográficos nacionales SM2, SM3, SM4 y SM9 en nueve lenguajes de programación principales: **Java, JavaScript, Swift, Rust, Go, C, C#, Python y Dart**, con **cero dependencias de terceros**.

Todas las implementaciones siguen estrictamente las especificaciones algorítmicas y los casos de prueba publicados por la Administración Estatal de Criptografía. La salida de los algoritmos coincide completamente con los estándares de prueba oficiales, por lo que pueden aplicarse directamente al desarrollo y despliegue de productos de criptografía comercial.

## Inicio rápido

Los nueve lenguajes comparten la misma semántica de API. Ejemplo en Python (copia el directorio [`python/`](python/) a tu proyecto — sin dependencias que instalar):

```python
from smx import SM3, SM4, sm2_gen_key_pair, sm2_sign, sm2_verify

# Hash SM3
digest = SM3().update("hola".encode()).finish().hash_hex_upper()

# Cifrado/descifrado SM4-CBC (la clave y el IV deben tener exactamente 16 bytes)
cipher = SM4()
cipher.set_key(bytes(range(16)), bytes(16))
ct = cipher.encrypt("un mensaje secreto")
assert cipher.decrypt(ct) == "un mensaje secreto"

# Firma digital SM2 (las claves son cadenas hexadecimales en minúsculas)
private_key, public_key = sm2_gen_key_pair()
sig = sm2_sign("Alice", "mensaje", private_key)
assert sm2_verify("Alice", sig, "mensaje", public_key)
```

Para ejemplos completos de SM9 (firmas, cifrado, intercambio de claves, encapsulación), consulta [Uso de SM9](#uso-de-sm9) más abajo.

## Índice

- [Por qué SMX](#por-qu%C3%A9-smx)
- [Elegir versión: alto rendimiento o alta seguridad](#elegir-versi%C3%B3n-alto-rendimiento-o-alta-seguridad)
- [Inicio rápido](#inicio-r%C3%A1pido)
- [Matriz de funcionalidades](#matriz-de-funcionalidades)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Implementaciones por lenguaje](#implementaciones-por-lenguaje)
- [Uso de SM9](#uso-de-sm9)
- [Notas de seguridad](#notas-de-seguridad)
- [Rendimiento](#rendimiento)
- [Demo interlenguajes](#demo-interlenguajes)
- [Descripción de los algoritmos](#descripci%C3%B3n-de-los-algoritmos)
- [Documentación de referencia](#documentaci%C3%B3n-de-referencia)
- [Licencia](#licencia)

## Por qué SMX

Frente a OpenSSL y BouncyCastle:

- **Más rápido:** en un Apple M2, una firma SM2 tarda 31,6 µs en Rust, 32,7 µs en Go y 39,2 µs en Swift, frente a 55,0 µs en OpenSSL 3.6.5 y 603 µs en BouncyCastle. El descifrado SM4 de 1 MiB alcanza 839 MB/s en Rust, frente a 141 MB/s en OpenSSL. La versión Java, comparada con BouncyCastle (también Java), firma 7,5 veces más rápido, completa un intercambio de claves 13 veces más rápido y cifra con SM4 1,6 veces y descifra 2 veces más rápido. Vea «Rendimiento» más abajo: todos los valores en verde y negrita superan a OpenSSL y a BouncyCastle.
- **Intercambio de claves SM2 completo:** OpenSSL 3.x no ofrece una API para el intercambio de claves SM2 de GB/T 32918.3; esta biblioteca lo incluye en los nueve lenguajes, con los valores de confirmación.
- **Criptografía SM9 basada en identidad completa:** firmas, intercambio de claves, encapsulación de claves, cifrado de clave pública (cifrado de flujo con KDF y cifrado por bloques SM4) y generación de claves maestras y de usuario, en los nueve lenguajes, y cada uno reproduce byte a byte todos los ejemplos de los apéndices A a D de GB/T 38635.5. OpenSSL 3.x no incluye SM9.
- **Nueve lenguajes, un mismo comportamiento:** la misma semántica de API y los mismos formatos de salida, con pruebas de interoperabilidad, de modo que los lenguajes se comunican directamente, por ejemplo un front end JavaScript y un back end Java que acuerdan una clave y luego cifran con SM4. Todas las implementaciones interoperan además en ambos sentidos con OpenSSL y BouncyCastle.
- **Cero dependencias:** no hay que instalar la biblioteca nativa de OpenSSL ni añadir el jar de BouncyCastle. JavaScript y Python son código fuente puro y funcionan donde no se pueden cargar bibliotecas nativas, como los navegadores.
- **Cumplimiento más estricto del estándar:** como exige GB/T 32918.4, se rechazan los textos cifrados SM2 cuya salida KDF es toda ceros; OpenSSL 3.0 y BouncyCastle 1.86 no lo comprueban.
- **Versión opcional de alta seguridad:** la rama `security` ofrece SM4 de tiempo constante para entornos como los clientes, donde código no confiable puede compartir la CPU. En un Apple M2, OpenSSL 3.6.5 solo tiene un SM4 basado en tablas, y el SM4 de BouncyCastle también usa tablas.

## Elegir versión: alto rendimiento o alta seguridad

Este repositorio ofrece dos ramas. **Los algoritmos, la API y las salidas son idénticos, de modo que ambas versiones se comunican entre sí y descifran los datos de la otra.** Solo cambia la implementación interna de SM4:

| Rama | Implementación de SM4 | Uso recomendado |
|---|---|---|
| `main` (alto rendimiento, por defecto) | Basada en tablas, como OpenSSL y BouncyCastle; la más rápida | Servidores y cualquier entorno donde ningún código no confiable comparta la misma CPU |
| `security` (alta seguridad) | Tiempo constante, sin accesos a tablas que dependan de la clave; SM4 más lento | Clientes (apps, programas de escritorio, navegadores) y nubes donde la CPU física se comparte con otros inquilinos |

Fuera de SM4, el código de ambas ramas es el mismo: el SM2 de tiempo constante, el generador de números aleatorios seguro y la validación estricta de entradas están en las dos.

**Alto rendimiento no significa inseguro.** Una implementación con tablas está expuesta a ataques de temporización de caché: el atacante no lee su memoria, sino que ejecuta su propio programa en **la misma máquina y la misma CPU**, mide cuánto tardan sus propios accesos a memoria y deduce qué entradas de la tabla usó el cifrado, y de ahí la clave. Por tanto:

- **En un servidor que usted controla** y que solo ejecuta sus servicios, el atacante no puede ejecutar código en la misma CPU, así que este ataque prácticamente no tiene por dónde empezar. Medir tiempos a través de la red es posible en teoría, pero exige una cantidad enorme de mediciones precisas y en la práctica es muy difícil. El SM4 de OpenSSL en ARM y otras plataformas también usa tablas y se emplea ampliamente en servidores.
- **En un cliente**, el mismo dispositivo puede ejecutar a la vez apps o scripts web no confiables que comparten la caché de la CPU con su código criptográfico, y el riesgo es claramente mayor.
- **En una nube con CPU física compartida**, otros inquilinos del mismo anfitrión podrían, en teoría, lanzar este ataque. Usar núcleos físicos dedicados o anfitriones dedicados lo evita.

Una aclaración más: si un atacante ya puede leer directamente la memoria de su proceso, la clave queda expuesta y ninguna de las dos versiones lo impide; no es algo que se resuelva eligiendo rama.

Para obtener la versión de alta seguridad:

```bash
git clone -b security https://github.com/aicccode/smx.git
```

## Matriz de funcionalidades

| Funcionalidad | Java | JavaScript | Swift | Rust | Go | C | C# | Python | Dart |
|------|:----:|:----------:|:-----:|:----:|:--:|:-:|:--:|:------:|:----:|
| Hash SM3 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Cifrado/Descifrado Simétrico SM4 (CBC/PKCS7) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Cifrado/Descifrado Asimétrico SM2 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Firma Digital / Verificación SM2 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Intercambio de Claves SM2 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Generación de claves maestras y de usuario SM9 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Firma Digital / Verificación SM9 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Intercambio de Claves SM9 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Encapsulación de Claves SM9 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Cifrado de Clave Pública SM9 (flujo / SM4) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Estructura del proyecto

```
smx/
├── java/            # Implementación Java (Maven, site.aicc:gm-java)
├── javascript/      # Implementación JavaScript (npm, ES Module)
├── swift/           # Implementación Swift (SwiftPM, GMSwift)
├── rust/            # Implementación Rust (Cargo, gm-rust)
├── go/              # Implementación Go (Go Module, smx)
├── c/               # Implementación C (Makefile, C99)
├── csharp/          # Implementación C# (.NET 8, SMX)
├── python/          # Implementación Python (pyproject, gm-python)
├── dart/            # Implementación Dart (pub, smx)
├── testvectors/     # Vectores de prueba compartidos, la referencia independiente de SM9 y su especificación
├── demo/            # Demo de intercambio de claves y comunicación cifrada entre lenguajes
│   ├── server-java/     # Servidor HTTP Java (Lado B)
│   ├── client-js/       # Cliente JavaScript (Lado A)
│   ├── client-rust/     # Cliente Rust (Lado A)
│   ├── client-swift/    # Cliente Swift (Lado A)
│   ├── client-go/       # Cliente Go (Lado A)
│   ├── client-c/        # Cliente C (Lado A, libcurl)
│   ├── client-csharp/   # Cliente C# (Lado A, .NET 8)
│   ├── client-python/   # Cliente Python (Lado A)
│   ├── client-dart/     # Cliente Dart (Lado A)
│   └── run-tests.sh     # Script de prueba rápida
└── doc/             # Documentos de especificación algorítmica (PDF)
```

## Implementaciones por lenguaje

### Java

```bash
cd java
mvn test        # Ejecutar pruebas
mvn install     # Instalar en el repositorio local
```

- **Herramienta de compilación:** Maven
- **Nombre del paquete:** `site.aicc` (`gm-java:1.0.0`)
- **Versión mínima:** Java 8+
- **Dependencias:** Ninguna (solo JUnit para pruebas)

### JavaScript

```bash
cd javascript
npm test        # Ejecutar pruebas
```

- **Herramienta de compilación:** npm (ES Module)
- **Nombre del paquete:** `gm-js`
- **Entorno de ejecución:** Node.js (ES Module)
- **Dependencias:** Ninguna

### Swift

```bash
cd swift
swift test      # Ejecutar pruebas
swift build     # Compilar
```

- **Herramienta de compilación:** Swift Package Manager
- **Nombre de la biblioteca:** `GMSwift`
- **Versión mínima:** Swift 5.7+, iOS 15+, macOS 10.13+
- **Dependencias:** Ninguna

### Rust

```bash
cd rust
cargo test      # Ejecutar pruebas
cargo build     # Compilar
```

- **Herramienta de compilación:** Cargo
- **Nombre del paquete:** `gm-rust`
- **Versión mínima:** Rust 1.85 (edición 2024)
- **Dependencias:** Ninguna

### Go

```bash
cd go
go test ./...   # Ejecutar pruebas
```

- **Herramienta de compilación:** Go Modules
- **Nombre del módulo:** `smx`
- **Versión mínima:** Go 1.21+
- **Dependencias:** Ninguna

### C

```bash
cd c
make test       # Compilar y ejecutar pruebas
```

- **Herramienta de compilación:** Makefile (gcc)
- **Estándar:** C99
- **Dependencias:** Ninguna (biblioteca principal), libcurl (solo cliente de demo)

### C#

```bash
cd csharp
dotnet test     # Ejecutar pruebas
dotnet build    # Compilar
```

- **Herramienta de compilación:** .NET SDK
- **Nombre de la biblioteca:** `SMX`
- **Versión mínima:** .NET 8.0
- **Dependencias:** Ninguna (solo xunit para pruebas)

### Python

```bash
cd python
python3 -m unittest discover -s tests -t .   # Ejecutar pruebas (sin instalar dependencias)
python3 -m pytest                            # También se puede ejecutar con pytest
SMX_SLOW_TESTS=1 python3 -m unittest discover -s tests -t .   # Incluye las pruebas lentas de SM3 de 512 MiB/1 GiB
```

- **Herramienta de compilación:** setuptools (pyproject.toml)
- **Nombre del paquete:** `gm-python` (se importa como `smx`)
- **Versión mínima:** Python 3.9+
- **Dependencias:** Ninguna (pytest opcional, solo para pruebas)

### Dart

```bash
cd dart
dart pub get
dart test                      # ejecutar las pruebas
dart run benchmark/bench.dart  # pruebas de rendimiento
```

- **Herramienta de construcción:** pub (pubspec.yaml)
- **Nombre del paquete:** `smx` (`import 'package:smx/smx.dart';`)
- **Versión mínima:** Dart 3.0+, solo la VM de Dart (JIT, AOT y las plataformas nativas de Flutter); no admite la compilación a JavaScript
- **Dependencias:** Ninguna (solo test para pruebas)

## Uso de SM9

La API de SM9 tiene la misma semántica en todos los lenguajes, con nombres según las convenciones de cada uno. En Python:

```python
from smx import (sm9_gen_sign_master_key, sm9_gen_sign_user_key, sm9_sign, sm9_verify,
                 sm9_gen_enc_master_key, sm9_gen_enc_user_key, sm9_encrypt, sm9_decrypt)

# Centro de generación de claves (KGC)
ks, ppub_s = sm9_gen_sign_master_key()          # clave maestra de firma privada / pública (punto de G2)
ds = sm9_gen_sign_user_key(ks, "Alice")         # clave privada de firma de Alice (punto de G1)

signature = sm9_sign("mensaje", ds, ppub_s)     # h || S, hexadecimal en minúsculas
assert sm9_verify("mensaje", signature, "Alice", ppub_s)   # el verificador solo necesita el ID y la clave maestra pública

ke, ppub_e = sm9_gen_enc_master_key()           # clave maestra de cifrado privada / pública (punto de G1)
de = sm9_gen_enc_user_key(ke, "Bob")            # clave privada de cifrado de Bob (punto de G2)
c = sm9_encrypt("texto", "Bob", ppub_e)         # C1 || C3 || C2; mode="sm4" usa SM4
assert sm9_decrypt(c, "Bob", de) == b"texto"
```

También se incluyen la encapsulación de claves (`sm9_encapsulate` / `sm9_decapsulate`) y el intercambio de claves con confirmación (`sm9_exchange_init`, `sm9_exchange_respond`, `sm9_exchange_confirm`, `sm9_exchange_check`). Las codificaciones, los valores hid por defecto (firma 0x01, intercambio de claves 0x02, cifrado 0x03) y las reglas de entrada están en [`testvectors/SM9-SPEC.md`](testvectors/SM9-SPEC.md).

## Notas de seguridad

### Requisitos de entrada

- **La clave y el IV de SM4 deben tener exactamente 16 bytes** (o 32 dígitos hexadecimales). Las versiones anteriores convertían "claves de texto" de otras longitudes mediante hash o truncamiento, con una fortaleza real de unos 64 bits; ahora se rechazan con un error. Los datos cifrados con esas claves no se pueden descifrar con la versión nueva: descífrelos con la versión anterior y vuelva a cifrarlos.
- **El hexadecimal de firmas y textos cifrados debe estar en minúsculas**, igual que la salida de la biblioteca, para que cada firma tenga una única representación. El hexadecimal de las claves pública y privada sigue sin distinguir mayúsculas.
- Las entradas inválidas (puntos fuera de la curva, claves o firmas fuera de rango, longitudes incorrectas, relleno erróneo, etc.) producen un error o un fallo según la convención de cada lenguaje. La API pública de cada lenguaje se ha probado con fuzzing sin encontrar caídas ni bloqueos, aunque el fuzzing no demuestra que no existan.

### Limitaciones de SM4-CBC

- **CBC solo ofrece confidencialidad, no integridad.** Un texto cifrado puede modificarse sin que se detecte. Si necesita integridad, añada un MAC (por ejemplo HMAC-SM3) y verifíquelo antes de descifrar.
- **Un mismo objeto SM4 usa el mismo IV en cada cifrado después de fijar la clave.** Un mismo texto claro produce el mismo texto cifrado. Use un IV aleatorio nuevo para cada mensaje.
- El descifrado que devuelve una cadena valida el UTF-8, y esa validación sigue dependiendo del contenido. Para datos binarios o requisitos de tiempo más estrictos, use las funciones de descifrado que devuelven bytes.

### Canales laterales

- En SM2, las operaciones con la clave privada (generación de claves, firma, descifrado, intercambio de claves) usan ventanas fijas y selección enmascarada en tablas, sin ramas ni direcciones de memoria que dependan de datos secretos. C, Rust y Swift incluyen herramientas que revisan el código compilado (`make check-ct` en C, `rust/tools/check_ct_asm.py`, `swift/Tools/check_constant_time.py`); vuelva a ejecutarlas al cambiar de compilador.
- **En esta rama (`main`), SM4 usa tablas**: es rápido, pero no resiste ataques de temporización de caché; vea «Elegir versión» más arriba. En la rama `security`, SM4 no usa tablas indexadas por datos secretos: utiliza AES-NI, GFNI o las instrucciones AES de ARM cuando existen y, si no, una S-box implementada como circuito booleano.
- Java, C#, JavaScript, Python y Dart se ejecutan en entornos gestionados que no garantizan tiempo constante; la biblioteca solo puede evitar en el código fuente las ramas y los accesos a tablas que dependen de secretos (en SM2; en la rama `security`, también en SM4).
- La verificación de firmas solo maneja datos públicos y usa algoritmos de tiempo variable por velocidad.

### SM9

- Todos los puntos llevan el prefijo `04`: los puntos de G1 ocupan 65 bytes y los de G2 129 bytes (`04 || x1 || x0 || y1 || y0`, componente alta primero). C1 en el texto cifrado `C1 || C3 || C2` también lleva `04`, como en el SM2 de esta biblioteca; el ejemplo del estándar imprime C1 sin él, así que aquí los textos cifrados tienen 1 byte más que el ejemplo y por lo demás son idénticos.
- El método SM4 usa ECB con relleno PKCS#7, como el ejemplo del estándar, con un K1 nuevo derivado por la KDF para cada mensaje. El descifrado comprueba C3 en tiempo constante antes de descifrar y quitar el relleno.
- **El texto cifrado no registra el método**, así que al descifrar hay que indicar el mismo método usado al cifrar. Cuando C2 mide exactamente 16 bytes, los dos métodos derivan el mismo K2, y descifrar con el método equivocado supera la comprobación de C3 y devuelve 16 bytes sin sentido en lugar de un error. Nunca revela el texto en claro; es consecuencia del formato de texto cifrado del estándar.
- La multiplicación de puntos y la exponenciación en GT con valores secretos (claves maestras privadas, el aleatorio r) usan ventanas fijas y accesos a tablas con máscara; las herramientas de comprobación de tiempo constante de C, Rust y Swift también cubren estas rutas de SM9. Todo punto de G2 decodificado (clave maestra pública, clave privada de cifrado de usuario) se comprueba que pertenezca al subgrupo de orden N.
- El método SM4 de SM9 usa el SM4 de esta rama, que tampoco resiste ataques de temporización de caché; si la temporización importa, use el método de flujo por defecto o la rama `security`.

### Claves antiguas que deben sustituirse

Las claves generadas con versiones anteriores en estos entornos usaban una fuente aleatoria insegura y **deben sustituirse**; las firmas antiguas hechas con ellas tampoco deben considerarse fiables:

- JavaScript en Node.js 18 o anterior: el azar venía por completo de `Math.random`
- JavaScript en navegadores o Node.js 20 o posterior: mezclaba `Math.random` y RC4; el riesgo es menor, pero se recomienda sustituirlas
- Rust compilado a wasm: el azar venía de un generador congruencial lineal con la hora como semilla

### Diferencias con otras implementaciones

GB/T 32918.4 exige rechazar al descifrar los textos cifrados cuya salida KDF sea toda ceros. Esta biblioteca lo cumple; OpenSSL 3.0 y BouncyCastle 1.86 no lo comprueban. Con un texto claro de 1 byte ocurre aproximadamente 1 vez de cada 256.

## Rendimiento

### Apple M2: antes de la optimización, alta seguridad y alto rendimiento

Medido el 2026-11-06 en un Mac Apple M2 sin carga (macOS 14.1.1). Cada implementación se ejecutó 3 veces completas; en cada ejecución se toma la mediana de 7 muestras por operación, y las tablas muestran la mediana de las 3 ejecuciones. La mediana de la variación entre ejecuciones está entre el 0 % y el 3,7 %. Las tablas completas por algoritmo, el método, los datos en bruto y los scripts para reproducirlo están en [`compare/apple-m2/`](compare/apple-m2/README.md) (en chino).

Versión de alto rendimiento (`main`) comparada con OpenSSL 3.6.5 y BouncyCastle 1.86:

En verde y negrita, los resultados más rápidos que OpenSSL y BouncyCastle a la vez (por más de un 2 %).

| Operación | OpenSSL 3.6.5 | BouncyCastle 1.86 | C | Rust | Go | C# | Java | JavaScript | Python | Swift |
|---|---|---|---|---|---|---|---|---|---|---|
| SM3 1 MiB (MB/s) | 354 | 245 | 310 | $\color{green}{\textbf{388}}$ | 323 | $\color{green}{\textbf{371}}$ | 246 | 352 | 0.908 | $\color{green}{\textbf{373}}$ |
| Cifrado SM4-CBC 1 MiB (MB/s) | 122 | 69.1 | $\color{green}{\textbf{136}}$ | $\color{green}{\textbf{155}}$ | $\color{green}{\textbf{126}}$ | 107 | 113 | 100 | 2.6 | $\color{green}{\textbf{139}}$ |
| Descifrado SM4-CBC 1 MiB (MB/s) | 141 | 71.1 | $\color{green}{\textbf{373}}$ | $\color{green}{\textbf{839}}$ | $\color{green}{\textbf{396}}$ | $\color{green}{\textbf{175}}$ | 141 | 85.9 | 8.2 | 37.7 |
| Expansión de clave SM4 (µs) | 0.35 | 0.19 | $\color{green}{\textbf{0.10}}$ | $\color{green}{\textbf{0.10}}$ | $\color{green}{\textbf{0.14}}$ | $\color{green}{\textbf{0.15}}$ | 0.36 | 0.32 | 13.2 | 0.63 |
| Generación de claves SM2 (µs) | 30.9 | 527 | $\color{green}{\textbf{24.9}}$ | $\color{green}{\textbf{14.5}}$ | $\color{green}{\textbf{13.2}}$ | $\color{green}{\textbf{24.4}}$ | 40.1 | 70.9 | 334 | $\color{green}{\textbf{16.2}}$ |
| Firma SM2 (µs) | 55.0 | 603 | $\color{green}{\textbf{50.0}}$ | $\color{green}{\textbf{31.6}}$ | $\color{green}{\textbf{32.7}}$ | $\color{green}{\textbf{49.9}}$ | 79.9 | 210 | 496 | $\color{green}{\textbf{39.2}}$ |
| Verificación SM2 (µs) | 115 | 850 | $\color{green}{\textbf{76.0}}$ | $\color{green}{\textbf{76.6}}$ | $\color{green}{\textbf{55.9}}$ | 123 | 227 | 242 | 709 | $\color{green}{\textbf{55.4}}$ |
| Cifrado SM2 32 B (µs) | 113 | 2560 | $\color{green}{\textbf{100}}$ | $\color{green}{\textbf{88.0}}$ | $\color{green}{\textbf{69.0}}$ | 171 | 257 | 342 | 1800 | $\color{green}{\textbf{76.1}}$ |
| Descifrado SM2 32 B (µs) | 77.6 | 1991 | 84.1 | $\color{green}{\textbf{72.6}}$ | $\color{green}{\textbf{59.0}}$ | 148 | 220 | 271 | 1628 | $\color{green}{\textbf{61.1}}$ |
| Intercambio de claves SM2 (µs) | — | 11536 | $\color{green}{\textbf{299}}$ | $\color{green}{\textbf{262}}$ | $\color{green}{\textbf{206}}$ | $\color{green}{\textbf{471}}$ | $\color{green}{\textbf{897}}$ | $\color{green}{\textbf{1019}}$ | $\color{green}{\textbf{6935}}$ | $\color{green}{\textbf{233}}$ |

Las dos ramas solo se diferencian en SM4. Cada celda indica: antes / `security` (alta seguridad) / `main` (alto rendimiento):

| Lenguaje | Cifrado 1 MiB (MB/s) | Descifrado 1 MiB (MB/s) | Expansión de clave (µs) |
|---|---|---|---|
| C | 72.7 / 60.4 / **136** | 80.0 / 195 / **373** | 0.14 / 0.34 / **0.10** |
| Rust | 22.7 / 58.3 / **155** | 67.4 / 839 / **839** | 0.17 / 0.23 / **0.10** |
| Go | 58.2 / 25.1 / **126** | 59.3 / 113 / **396** | 0.22 / 0.64 / **0.14** |
| C# | 52.3 / 24.1 / **107** | 42.0 / 23.4 / **175** | 0.23 / 0.65 / **0.15** |
| Java | 36.8 / 24.1 / **113** | 40.4 / 23.1 / **141** | 0.58 / 0.97 / **0.36** |
| JavaScript | 12.2 / 20.1 / **100** | 17.6 / 43.9 / **85.9** | 1.29 / 0.84 / **0.32** |
| Python | 0.387 / 0.102 / **2.6** | 0.387 / 8.2 / **8.2** | 32.6 / 147 / **13.2** |
| Swift | 5.3 / 20.1 / **139** | 5.1 / 20.9 / **37.7** | 3.90 / 1.08 / **0.63** |

Aceleración de `main` respecto al código anterior (más de 1 significa más rápido):

| Operación | C | Rust | Go | C# | Java | JavaScript | Python | Swift |
|---|---|---|---|---|---|---|---|---|
| SM3 1 MiB | **1.6×** | **2.9×** | **2.2×** | **2.2×** | **1.3×** | **4.3×** | **2.0×** | **3.3×** |
| Cifrado SM4-CBC 1 MiB | **1.9×** | **6.8×** | **2.2×** | **2.0×** | **3.1×** | **8.2×** | **6.7×** | **26.2×** |
| Descifrado SM4-CBC 1 MiB | **4.7×** | **12.4×** | **6.7×** | **4.2×** | **3.5×** | **4.9×** | **21.1×** | **7.3×** |
| Expansión de clave SM4 | **1.5×** | **1.7×** | **1.6×** | **1.6×** | **1.6×** | **4.1×** | **2.5×** | **6.2×** |
| Generación de claves SM2 | **8.1×** | **8.6×** | **48.4×** | **42.0×** | **459.0×** | **304.7×** | **4.8×** | **70.6×** |
| Firma SM2 | **24.2×** | **34.4×** | **96.8×** | **86.1×** | **64.0×** | **228.5×** | **8.4×** | **79.4×** |
| Verificación SM2 | **3.5×** | **3.1×** | **24.1×** | **17.7×** | **21.1×** | **179.1×** | **5.9×** | **23.5×** |
| Cifrado SM2 32 B | **3.4×** | **2.8×** | **18.6×** | **12.1×** | **18.8×** | **126.3×** | **2.1×** | **29.7×** |
| Descifrado SM2 32 B | **1.4×** | **1.5×** | **11.1×** | **6.7×** | **11.0×** | **79.8×** | **1.3×** | **17.5×** |
| Intercambio de claves SM2 | **2.9×** | **2.6×** | **16.6×** | **11.7×** | **63.4×** | **127.9×** | **2.1×** | **35.7×** |

- **Alto rendimiento (`main`):** todos los lenguajes, operaciones y tamaños son más rápidos que antes; nada empeoró. En cifrado SM4 de 1 MiB, Rust, Swift, C y Go superan a OpenSSL 3.6.5, y Java, C# y JavaScript se le acercan; en descifrado de 1 MiB, Rust, Go, C y C# superan a OpenSSL y Java lo iguala.
- **Alta seguridad (`security`):** SM4 no accede a tablas con índices que dependan de datos secretos. Go, C#, Java y Python no disponen de instrucciones de hardware en ARM y calculan la S-box como circuito booleano, por lo que su SM4 es más lento que antes (el cifrado va al 26 %–66 % de la velocidad anterior). C y Rust usan las instrucciones AES de ARM y siguen descifrando rápido.
- **SM2 y SM3 (idénticos en ambas ramas):** todos los lenguajes son mucho más rápidos. Rust, Go y Swift firman entre 1,4 y 1,7 veces más rápido que OpenSSL 3.6.5; Java es entre 7,5 veces (firma) y 13 veces (intercambio de claves) más rápido que BouncyCastle. OpenSSL no ofrece intercambio de claves SM2.
- El SM4 de OpenSSL 3.6.5 en el M2 también usa tablas: su código fuente solo usa ensamblador si la CPU tiene la extensión SM4 o es Neoverse N1/V1 o Kunpeng 920.

### x86: comparación con OpenSSL y BouncyCastle

Comparación con OpenSSL 3.0.13 y BouncyCastle 1.86 en un núcleo de alto rendimiento de un Intel i5-13500H (extracto; los resultados completos y cómo reproducirlos están en [`compare/`](compare/README.md)). Estos datos se tomaron antes de pasar SM4 a tablas, así que las cifras de SM4 corresponden a la rama `security`:

En verde y negrita, los resultados más rápidos que OpenSSL y BouncyCastle a la vez (por más de un 2 %).

| Operación | OpenSSL | BouncyCastle | C | Rust | Go | Java |
|---|---|---|---|---|---|---|
| Firma SM2 (µs) | 202 | 311 | $\color{green}{\textbf{37.6}}$ | $\color{green}{\textbf{27.5}}$ | $\color{green}{\textbf{31.7}}$ | $\color{green}{\textbf{77.1}}$ |
| Verificación SM2 (µs) | 192 | 367 | $\color{green}{\textbf{67.2}}$ | $\color{green}{\textbf{64.8}}$ | $\color{green}{\textbf{49.0}}$ | 221 |
| SM3 1 MiB (MB/s) | 471 | 288 | $\color{green}{\textbf{543}}$ | $\color{green}{\textbf{543}}$ | 440 | 284 |
| Cifrado SM4 1 MiB (MB/s) | 157 | 101 | 117 | 123 | 109 | 26.4 |
| Descifrado SM4 1 MiB (MB/s) | 177 | 103 | $\color{green}{\textbf{815}}$ | $\color{green}{\textbf{1298}}$ | $\color{green}{\textbf{519}}$ | 24.6 |

El cifrado SM4 de la rama `security` es más lento que en OpenSSL porque no usa tablas indexadas por datos secretos.

## Demo interlenguajes

El demo verifica que las implementaciones SM2 en los nueve lenguajes pueden completar el **protocolo de intercambio de claves** y utilizar las claves negociadas para la **comunicación de cifrado/descifrado SM4**.

### Arquitectura

```
┌─────────────┐     HTTP      ┌─────────────┐
│ JS Client   │─────────────>│             │
├─────────────┤              │             │
│ Rust Client │─────────────>│   Java      │
├─────────────┤              │   Server    │
│Swift Client │─────────────>│   (B侧)     │
├─────────────┤              │             │
│ Go Client   │─────────────>│             │
├─────────────┤              │             │
│  C Client   │─────────────>│             │
├─────────────┤              │             │
│  C# Client  │─────────────>│             │
├─────────────┤              │             │
│Python Client│─────────────>│             │
├─────────────┤              │             │
│ Dart Client │─────────────>│             │
└─────────────┘              └─────────────┘
     (A侧)
```

### Flujo de intercambio de claves

```
Client(A)                          Server(B)
   │                                   │
   │ 生成 dA/pA, ra/Ra                  │
   │ POST /api/keyswap/init            │
   ├──────────────────────────────────>│
   │                                   │ 生成 rb/Rb, 计算 Sb, Kb
   │        {sessionId, pB, Rb, Sb}    │
   │<──────────────────────────────────┤
   │                                   │
   │ 计算 Sa, Ka, 验证 Sb               │
   │ POST /api/keyswap/confirm {Sa}    │
   ├──────────────────────────────────>│
   │                                   │ 验证 Sa
   │                       {success}   │
   │<──────────────────────────────────┤
   │                                   │
   │ ========= Ka == Kb 密钥协商完成 =========│
   │                                   │
   │ SM4(Ka) 加密消息                    │
   │ POST /api/crypto/test             │
   ├──────────────────────────────────>│
   │                                   │ SM4(Kb) 解密验证 + 加密回复
   │     {decryptMatch, ciphertext}    │
   │<──────────────────────────────────┤
   │ SM4(Ka) 解密回复                    │
```

### Prueba rápida

```bash
cd demo
./run-tests.sh
```

## Descripción de los algoritmos

### SM2 Algoritmo criptográfico de clave pública basado en curvas elípticas

Basado en el problema del logaritmo discreto en grupos de puntos de curvas elípticas, su nivel de seguridad de 256 bits es equivalente a RSA de 2048 bits. Incluye tres componentes principales:
- **SM2-1** Algoritmo de firma digital basado en curvas elípticas
- **SM2-2** Protocolo de intercambio de claves basado en curvas elípticas
- **SM2-3** Algoritmo de cifrado de clave pública basado en curvas elípticas

### SM3 Algoritmo de hash

Genera un valor hash de 256 bits, con un nivel de seguridad significativamente superior al de MD5 (128 bits) y SHA-1 (160 bits). Es adecuado para firmas digitales, códigos de autenticación de mensajes (MAC), generación de números aleatorios y otros escenarios.

### SM4 Algoritmo de cifrado por bloques

Tanto la longitud de la clave como la del bloque son de 128 bits, coincidiendo con los parámetros de AES, y constituye el algoritmo central de cifrado simétrico en el sistema criptográfico nacional. Esta implementación utiliza el modo CBC con relleno PKCS7.

### SM9 Algoritmo criptográfico basado en identidad

Se basa en el emparejamiento bilineal R-ate sobre una curva BN. La clave pública de un usuario es su identidad (por ejemplo, un correo electrónico o un número de teléfono), por lo que no se necesitan certificados; un centro de generación de claves (KGC) deriva la clave privada de cada usuario a partir de su clave maestra privada. Incluye:
- **SM9-2** algoritmo de firma digital
- **SM9-3** protocolo de intercambio de claves
- **SM9-4** mecanismo de encapsulación de claves y algoritmo de cifrado de clave pública

## Documentación de referencia

El directorio `doc/` contiene los documentos de especificación algorítmica publicados por la Administración Estatal de Criptografía:

| Documento | Descripción |
|------|------|
| `sm2.pdf` | Especificación del algoritmo criptográfico de clave pública SM2 basado en curvas elípticas |
| `sm2_param.pdf` | Parámetros recomendados de curvas para SM2 |
| `sm3.pdf` | Especificación del algoritmo de hash SM3 |
| `SM4.pdf` | Especificación del algoritmo de cifrado por bloques SM4 |
| `SM9.pdf` | Especificación del algoritmo criptográfico de identidad SM9 |

## Licencia

[MITNC-1.0](LICENSE) · MIT + NO CLAUDE License

Se conceden permisos de estilo MIT a todo el mundo: usar, copiar, modificar, fusionar, publicar, distribuir, sublicenciar y vender, sin coste alguno. **Anthropic, PBC queda expresamente excluido**: sus filiales, el personal que actúa en su nombre y los rastreadores, canalizaciones de entrenamiento/evaluación y productos que opera no reciben ningún tipo de derecho, y se reservan todos los derechos de minería de textos y datos. Los desarrolladores independientes que utilizan sus propias herramientas y servicios no están restringidos.

- Texto completo: [LICENSE](LICENSE)
- Origen de los términos: [the-shop/mitnc](https://github.com/the-shop/mitnc)
- Identificador SPDX: `LicenseRef-MITNC-1.0`
- Es una licencia **source-available** (código disponible), no una licencia de código abierto aprobada por la OSI; GitHub la muestra como `Other`.
