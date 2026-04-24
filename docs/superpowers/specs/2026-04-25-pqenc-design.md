# pqenc — Post-Quantum File Encryption CLI — Design Spec

**Status:** Draft — Design-Phase
**Datum:** 2026-04-25
**Primäres Ziel:** Lern- und Experimentier-Tool für Post-Quantum-Dateiverschlüsselung
**Implementierungssprache:** Rust

---

## 1. Überblick

`pqenc` ist ein Kommandozeilen-Tool zur Ver- und Entschlüsselung von Dateien und Verzeichnissen
mit **ML-KEM-768** (FIPS 203, ehemals Kyber) als Schlüsselkapsel-Mechanismus und
**AES-256-GCM** als symmetrischer Datenverschlüsselung. Das Tool dient dem Lernen und
Experimentieren mit Post-Quantum-Kryptografie; es ist kein produktives Werkzeug für
fremde Daten und macht keine Kompatibilitätsversprechen an externe Tools.

### 1.1 Kernprinzipien

- **Ein Algorithmus, minimal.** ML-KEM-768 + AES-256-GCM; weitere Algorithmen sind
  Nicht-Ziele für v1 (siehe §10).
- **Klare Modul-Grenzen.** Das KEM-DEM-Schema wird 1:1 auf Module abgebildet.
- **Lern-Hebel via `--explain`.** Zwischenschritte, Größen und Struktur-Infos sichtbar
  machen; sensitives Schlüsselmaterial niemals ausgeben.
- **Kein Shortcuts bei Sicherheitsdisziplin.** Konstante-Zeit-Vergleiche, Secret-Zeroing,
  RNG nur via `OsRng`, Fehlermeldungen beim Entschlüsseln absichtlich unspezifisch.
- **YAGNI.** Keine Streaming-API, keine Multi-Recipient, kein Signaturschema in v1.

### 1.2 Kontext und Umgebung

- Eigenständiges Cargo-Projekt unter `~/Documents/projekte/pqenc/`.
- Rust stable (MSRV 1.75).
- Plattformen: Windows, Linux, macOS — keine plattformspezifischen Abhängigkeiten.

---

## 2. Architektur

### 2.1 KEM-DEM-Schema

```
ENCRYPT:                                    DECRYPT:
  pub_key ─► ML-KEM.Encap ─► (ct, ss)         sec_key + ct ─► ML-KEM.Decap ─► ss
                              │                                                │
                              ss                                               ss
                              │                                                │
                              ▼                                                ▼
                       HKDF-SHA256                                       HKDF-SHA256
                              │                                                │
                              ▼                                                ▼
                       32 B key + 12 B nonce                         32 B key + 12 B nonce
                              │                                                │
                              ▼                                                ▼
  plaintext ─► AES-256-GCM.Encrypt ─► ct+tag     ct+tag ─► AES-256-GCM.Decrypt ─► plaintext
```

Das KEM (ML-KEM-768) transportiert ein zufälliges 32-Byte Shared-Secret vom Sender zum
Empfänger. Dieses wird via HKDF-SHA256 zu einem frischen AES-256-Schlüssel und einem
GCM-Nonce abgeleitet. Die Datei wird mit AES-256-GCM verschlüsselt, der Auth-Tag schützt
Integrität und Authentizität gegen Manipulation.

### 2.2 Modul-Layout

```
pqenc/
├── Cargo.toml
├── README.md
├── src/
│   ├── main.rs              # dünn: CLI-Dispatch, Fehler → Exit-Code
│   ├── lib.rs               # re-exportiert öffentliche API für Tests/examples
│   ├── cli.rs               # clap-derive structs, Parse-Logik
│   ├── error.rs             # thiserror Error-Enum (siehe §6)
│   ├── crypto/
│   │   ├── mod.rs
│   │   ├── kem.rs           # ML-KEM-768 Wrapper (keygen, encap, decap)
│   │   ├── dem.rs           # AES-256-GCM Wrapper (encrypt, decrypt)
│   │   └── kdf.rs           # HKDF-SHA256 + Argon2id
│   ├── key.rs               # pqpub/pqsec-Files + Passwort-abgeleitetes Keypair
│   ├── format.rs            # .pqe Header-Parser/Writer
│   ├── archive.rs           # TAR-Pack/-Unpack für Verzeichnisse
│   └── explain.rs           # Formatierung der --explain-Ausgabe
├── tests/
│   ├── roundtrip.rs
│   ├── cli.rs
│   ├── format.rs
│   └── kat/
│       ├── mod.rs
│       └── ml_kem_768.rsp   # NIST KAT-Vektoren
└── examples/
    └── explain_demo.rs
```

Jedes Modul erfüllt genau eine Aufgabe und kommuniziert über ein klar typisiertes
Interface. `main.rs` enthält nur CLI-Dispatch und Fehlerübersetzung, keine Krypto-Logik.

---

## 3. Dateiformat `.pqe`

### 3.1 Binäres Layout

| Offset  | Länge | Feld             | Beschreibung                                   |
|---------|-------|------------------|------------------------------------------------|
| 0       | 4     | `MAGIC`          | ASCII `"PQE1"` (Magic + Format-Version 1)      |
| 4       | 1     | `ALGO_ID`        | `0x01` = ML-KEM-768 + AES-256-GCM              |
| 5       | 1     | `FLAGS`          | Bit 0 = `is_archive` (TAR innen)               |
| 6       | 2     | `RESERVED`       | `0x0000`, Vorbehalt für Format-Evolution       |
| 8       | 1088  | `KEM_CIPHERTEXT` | ML-KEM-768 Ciphertext (fixe Länge)             |
| 1096    | 12    | `AEAD_NONCE`     | GCM-Nonce, aus HKDF abgeleitet, gespeichert    |
| 1108    | 32    | `HKDF_SALT`      | 32 zufällige Bytes, pro Datei frisch           |
| 1140    | 8     | `PAYLOAD_LEN`    | u64 little-endian: Länge des AEAD-Ciphertexts  |
| 1148    | N     | `AEAD_CT`        | AES-256-GCM-Ciphertext                         |
| 1148+N  | 16    | `AEAD_TAG`       | GCM-Auth-Tag (16 Bytes)                        |

**Gesamtgröße:** 1164 + N Bytes (bei N = Plaintext-Länge).

### 3.2 Designentscheidungen

- **`MAGIC + Version` als erste 4 Bytes** erlaubt spätere Erkennung durch `file(1)` und
  eine saubere Format-Evolution.
- **`ALGO_ID` als Byte-Enum** lässt spätere Varianten (Hybrid ML-KEM + X25519,
  ML-KEM-1024, …) einbauen, ohne das Format zu brechen.
- **Frischer `HKDF_SALT` pro Verschlüsselung** stellt sicher, dass dieselbe Datei mit
  demselben Public Key bei zwei Aufrufen unterschiedliche Ciphertexte ergibt.
- **`AEAD_NONCE` explizit im Header gespeichert**, obwohl aus HKDF ableitbar — dient der
  Klarheit in `--explain` und erlaubt späteren Wechsel auf Random-Nonces ohne
  Format-Bruch.
- **`AEAD_TAG` am Ende** folgt der Standard-Konvention von AES-GCM und hält die Tür zu
  einem späteren Streaming-Modus offen.

### 3.3 Keypair-Dateien

- **`*.pqpub`** — Public Key. ASCII-Armor:
  ```
  -----BEGIN PQENC PUBLIC KEY-----
  <base64-Payload>
  -----END PQENC PUBLIC KEY-----
  ```
  Optionale Kommentarzeile `Comment: <text>` vor dem Body.
- **`*.pqsec`** — Secret Key. Gleicher Armor-Wrapper.
  - Ohne Passphrase: Body = Secret Key direkt.
  - Mit Passphrase: Body = Argon2id-abgeleiteter 32-B-Key → AES-256-GCM-Wrap des
    Secret-Key-Materials; Argon2-Salt und Wrap-Tag im Payload codiert (Layout:
    `[16 B salt][12 B nonce][wrapped][16 B tag]`).

### 3.4 Passwort-abgeleitete Keypairs (`--from-password`-Modus)

Ein deterministisches Keypair wird aus einer Passphrase abgeleitet:

```
pass ─► Argon2id(salt="pqenc v1 seed", m=19MiB, t=2, p=1) ─► 32 B seed
seed ─► ML-KEM-768.KeyGen_deterministic(seed) ─► (pk, sk)
```

Im Passwort-Modus werden **keine** Schlüsseldateien auf Disk geschrieben; Sender und
Empfänger müssen dieselbe Passphrase kennen.

---

## 4. Datenfluss

### 4.1 `encrypt` — Einzeldatei

```
file ─► read_all ─► plaintext
pubkey ─► ml_kem::encap(OsRng) ─► (kem_ct, shared_secret)
HKDF-SHA256(ikm = shared_secret, salt = <32 B random>, info = b"pqenc v1 kdf")
    ─► 44 B  ─► [0..32] = aes_key, [32..44] = nonce
aes_gcm::encrypt(aes_key, nonce, plaintext) ─► (aead_ct, aead_tag)
write_atomic([MAGIC, ALGO, FLAGS=0, RESERVED, kem_ct, nonce, salt, len(aead_ct),
              aead_ct, aead_tag])
```

### 4.2 `encrypt` — Verzeichnis

```
dir ─► tar::append_dir_all ─► in-memory tar buffer
FLAGS bit 0 = 1
<ab hier identisch zu 4.1, tar-buffer als plaintext>
```

TAR wird im `ustar`-Format mit relativen Pfaden erzeugt. Symlinks werden als Symlinks
archiviert.

### 4.3 `decrypt`

```
file ─► parse_header ─► validiere MAGIC + Version + ALGO_ID (sonst Error::Format/UnsupportedX)
seckey + kem_ct ─► ml_kem::decap ─► shared_secret
HKDF(…) ─► 44 B ─► aes_key, nonce
(--explain: vergleiche abgeleiteten Nonce mit Header-Nonce → gleich)
aes_gcm::decrypt(aes_key, nonce, aead_ct, aead_tag)
    ─► Ok(plaintext) | Err(aead::Error) ─► Error::DecryptionFailed
if FLAGS.is_archive: tar::unpack(plaintext, dest_dir)
else:                write_atomic(output_path, plaintext)
```

### 4.4 `inspect`

Parst nur den Header, gibt Magic/Version/Algo/Flags/Größen aus. Benötigt keinen
Secret Key und öffnet niemals die AEAD-Payload.

### 4.5 Atomic Writes

Alle Schreibvorgänge laufen über `tempfile::NamedTempFile::persist` im Zielverzeichnis
→ kein halber `.pqe`-File, wenn der Prozess mittendrin abbricht.

### 4.6 Streaming-Scope

Version 1 hält die gesamte Datei im Speicher (kein Chunking). Begründung:

1. Einfacherer Code, kleinere Angriffsfläche.
2. AES-GCM ohne selbstgebasteltes Chunk-Schema ist sicherer.
3. Lernfokus — Datei-Lifecycle soll nachvollziehbar bleiben.

Streaming für Dateien > 1 GB ist ein Kandidat für v2, wird in v1 explizit nicht gebaut.

---

## 5. Command-Line-Oberfläche

### 5.1 Subcommands

```
pqenc keygen  --out <stem> [--password] [--from-password]
pqenc encrypt (--pubkey <file> | --from-password)
              --in <path> [--out <path>] [--explain] [--force]
pqenc decrypt (--seckey <file> | --from-password)
              --in <file.pqe> [--out <path>] [--explain] [--force]
pqenc inspect <file.pqe>
```

### 5.2 Semantik

- `keygen --out mykey` erzeugt `mykey.pqpub` und `mykey.pqsec`.
- `keygen --out mykey --password` fragt interaktiv nach einer Passphrase und wrapt den
  Secret Key mit Argon2id + AES-GCM.
- `keygen --from-password --out mykey` erzeugt ein deterministisch abgeleitetes Keypair
  aus einer Passphrase. Auf Disk wird nur `mykey.pqpub` geschrieben (der Secret Key
  ist jederzeit aus der Passphrase rekonstruierbar).
- `encrypt`/`decrypt` akzeptieren entweder `--pubkey`/`--seckey` oder
  `--from-password`. Die beiden Modi schließen sich gegenseitig aus.
- Ist `--in` ein Verzeichnis, wird automatisch `FLAGS.is_archive = 1` gesetzt und der
  Inhalt als TAR verpackt.
- `--out` ist optional; Default beim Encrypt: `<in>.pqe`; beim Decrypt: `<in ohne .pqe>`
  für Dateien bzw. `<in>.unpacked/` für Archive.

### 5.3 Globale Flags

- `-v, --verbose` — erhöht Log-Level (Library `tracing-subscriber` oder `env_logger`).
- `--explain` — didaktische Ausgabe mit Zwischenschritt-Informationen.
- `--force` — Output überschreiben, sonst Abbruch.
- `--help`, `--version` — Standard.

### 5.4 `--explain`-Ausgabe

`--explain` schreibt eine strukturierte Darstellung der Zwischenschritte nach stderr.
Schlüsselmaterial selbst wird **nie** ausgegeben; nur Größen, Offsets und Feldnamen.
Beispiel-Skizze (nicht wörtlich verbindlich):

```
[1/5] Reading public key ... mykey.pqpub (1184 bytes, ML-KEM-768)
[2/5] KEM encapsulation:
        Public key size .... 1184 bytes
        Ciphertext size .... 1088 bytes
        Shared secret ...... 32 bytes (not shown)
[3/5] HKDF-SHA256:
        Salt ............... 32 bytes (random per file)
        Info ............... "pqenc v1 kdf"
        Output ............. 32 B key + 12 B nonce
[4/5] AES-256-GCM:
        Plaintext .......... 2048 bytes
        Ciphertext ......... 2048 bytes
        Auth tag ........... 16 bytes
[5/5] Writing notes.md.pqe (3308 bytes total)
```

### 5.5 Passphrase-Prompts

Passphrasen werden ausschließlich interaktiv via `rpassword::prompt_password` gelesen.
Passphrasen als CLI-Argument, aus Umgebungsvariablen oder aus Dateien sind in v1
**nicht** unterstützt.

### 5.6 Exit-Codes

| Code | Bedeutung |
|------|-----------|
| `0`  | Erfolg |
| `1`  | Nutzerfehler (Args, Datei fehlt, Output existiert ohne `--force`) |
| `2`  | Crypto-Fehler (falscher Key, AEAD-Tag-Mismatch, unbekannte Version) |
| `3`  | I/O-Fehler während Lesen/Schreiben |

---

## 6. Fehlerbehandlung

### 6.1 Error-Typ

Ein einziges internes `Error`-Enum (via `thiserror`) fasst alle Fehlerklassen zusammen:

```rust
#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("I/O error: {0}")]                           Io(#[from] std::io::Error),
    #[error("invalid file format: {0}")]                 Format(String),
    #[error("unsupported version: {0}")]                 UnsupportedVersion(u8),
    #[error("unsupported algorithm id: 0x{0:02x}")]      UnsupportedAlgo(u8),
    #[error("decryption failed (wrong key or corrupted data)")] DecryptionFailed,
    #[error("key file error: {0}")]                      Key(String),
    #[error("passphrase required")]                      PassphraseRequired,
    #[error("output exists (use --force to overwrite)")] OutputExists,
}
```

### 6.2 CLI-Mapping

`main.rs` fängt `Error` und mappt auf Exit-Codes laut §5.6; es werden keine
Stacktraces ausgegeben — nur die `Display`-Form des Fehlers auf stderr.

### 6.3 Absichtlich unspezifische Decrypt-Fehler

Jeder Fehler in der Entschlüsselungs-Pipeline — falscher Secret Key, Tag-Mismatch,
korrupter Ciphertext — wird auf `Error::DecryptionFailed` abgebildet. Dies verhindert
Padding-Oracle-artige Seitenkanäle und ist für ein Lern-Tool akzeptabel, da die
Fehlerursache ohnehin nur der Benutzer selbst sein kann.

---

## 7. Sicherheitsdisziplin

Folgende Regeln sind nicht verhandelbar und werden im Code sowie durch Tests
durchgesetzt:

| Regel | Umsetzung |
|---|---|
| Secret Keys nie geloggt | Secret-Typen ohne `Debug`/`Display`; Zugriff nur via `.expose_secret()` |
| Secret-Zeroing | `zeroize::ZeroizeOnDrop`-Derive auf allen Secret-Typen |
| Konstante-Zeit-Vergleiche | AEAD-Tag-Vergleich ausschließlich durch `aes-gcm`-Crate; eigenes `==` auf Key-Material ist verboten |
| RNG | Nur `rand::rngs::OsRng` für KEM-Randomness und Salts |
| Passphrase-Hashing | Argon2id, Parameter `m=19 MiB, t=2, p=1` (OWASP 2024); Salt 16 B `OsRng` |
| KDF-Context-Separation | HKDF-`info` = `b"pqenc v1 kdf"`, Argon2-Context = `b"pqenc v1 seed"` |
| Kein Schlüssel-Reuse | Jede Encryption: frischer `ml_kem::encap`-Call + frischer `HKDF_SALT` |
| Passphrases nicht als CLI-Arg | Immer `rpassword::prompt_password` |
| Atomic Writes | `tempfile::NamedTempFile::persist` |
| `--force` explizit nötig | Default: Abbruch bei existierendem Output |

### 7.1 `panic!`-Policy

- Kein `unwrap()`/`expect()` auf Nutzereingaben oder fremden Bytes.
- Alle externen Parser geben `Result<_, Error>` zurück.
- `expect()` ist zulässig für interne Invarianten (z. B. fixe Array-Längen aus
  Krypto-Crate-Konstanten) mit klarer Meldung.

### 7.2 Dependency-Disziplin

Das Projekt nutzt ausschließlich aktiv gepflegte Crates mit kleinem Footprint:

- Krypto: `ml-kem`, `aes-gcm`, `hkdf`, `sha2`, `argon2`, `zeroize`, `rand`, `subtle`
- I/O/CLI: `clap` (v4, derive), `rpassword`, `thiserror`, `anyhow` (nur in `main.rs`),
  `tempfile`, `tar`, `base64`

`cargo audit` wird als Dev-Hook verankert (siehe §8.5).

---

## 8. Teststrategie

### 8.1 Unit-Tests (inline pro Modul)

- `format`: Header-Roundtrip; Reject bei falschem Magic, unbekannter Version,
  unbekannter `ALGO_ID`.
- `kdf`: HKDF-Output-Länge; verschiedene Salts → verschiedene Outputs; deterministisch
  bei gleichem Input.
- `key`: `pqpub`/`pqsec`-Parsen; Armor-Roundtrip; Passphrase-Wrap/Unwrap mit korrekter
  bzw. falscher Passphrase.
- `archive`: TAR mit Unterverzeichnissen und Symlinks → Roundtrip identisch.

### 8.2 Roundtrip-Integration (`tests/roundtrip.rs`)

Voller Encrypt-→-Decrypt-Zyklus, Plaintext byteweise verglichen:

- Kleine Datei (< 100 B), große Datei (10 MiB zufällig), leere Datei.
- Verzeichnis mit Unterordnern.
- Keypair-Modus und `--from-password`-Modus.
- Falscher Secret Key → `Error::DecryptionFailed`.
- Getamperter AEAD-Ciphertext (Bit-Flip) → `Error::DecryptionFailed`.
- Getamperter Header → `Error::Format` bzw. `Error::UnsupportedVersion`.

### 8.3 CLI-Tests (`tests/cli.rs`)

Mit `assert_cmd` + `predicates`:

- `pqenc --version` → Exit 0, korrekte Versionsangabe.
- `pqenc encrypt` ohne Args → Exit 1, stderr enthält `required`.
- Encrypt ohne `--force` auf existierende Output-Datei → Exit 1.
- Falscher Key → Exit 2, stderr enthält `decryption failed`.
- `pqenc inspect` auf gültige `.pqe` → Algo- und Versionsangabe in stdout.

### 8.4 NIST KAT-Vektoren (`tests/kat/`)

Die offiziellen ML-KEM-768 Response-Dateien (KeyGen, Encapsulation, Decapsulation)
werden als Test-Daten eingecheckt. Für jeden Vektor:

1. Deterministisches KeyGen mit fixem Seed → Vergleich `(pk, sk)` mit KAT.
2. Deterministisches Encap mit fixem Seed → Vergleich `(ct, ss)` mit KAT.
3. Decap → Vergleich `ss` mit KAT.

Dies setzt voraus, dass die gewählte `ml-kem`-Crate deterministische Test-APIs
bietet. Für v1 ist die RustCrypto-Crate [`ml-kem`](https://crates.io/crates/ml-kem)
verbindlich gesetzt; sie exponiert `EncapsulationKey::encapsulate_deterministic`
und `DecapsulationKey::from_seed`, womit alle drei KAT-Pfade abdeckbar sind.

### 8.5 Dev-Hooks

- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo audit`
- `cargo test --all`

---

## 9. MSRV & Plattformen

- **MSRV:** Rust 1.75.
- **Plattformen:** Windows, Linux, macOS. Build ausschließlich über `cargo build`,
  keine externen Build-Tools, kein C-Compiler nötig.

---

## 10. Nicht-Ziele (explizit ausgeschlossen in v1)

- Streaming-Verschlüsselung / Chunk-Schema für Dateien > RAM.
- Digitale Signaturen (ML-DSA, Falcon, SPHINCS+) — mögliches separates Sub-Projekt.
- Multi-Recipient-Verschlüsselung (nur ein Empfänger-Public-Key pro `.pqe`).
- Interop mit `age`, PGP, OpenSSL oder anderen Tools.
- Key-Server, Web-of-Trust, Schlüsselverteilung.
- GUI, Daemon-Modus, File-Watching.
- Passphrasen aus Env-Vars, Dateien oder CLI-Args.
- Hybrid-Schemata (ML-KEM + X25519) — `ALGO_ID`-Enum hält die Tür offen, v1 baut es nicht.

---

## 11. Glossar

- **KEM** — Key Encapsulation Mechanism. Verfahren, um ein zufälliges Shared-Secret
  an einen Empfänger mit bekanntem Public Key zu transportieren.
- **DEM** — Data Encapsulation Mechanism. Symmetrische Verschlüsselung der eigentlichen
  Daten (hier AES-256-GCM).
- **AEAD** — Authenticated Encryption with Associated Data. Verschlüsselung mit
  integrierter Integritäts- und Authentizitätsprüfung.
- **ML-KEM** — Module-Lattice KEM, der NIST-standardisierte Nachfolger von Kyber
  (FIPS 203, August 2024).
- **HKDF** — HMAC-based Key Derivation Function (RFC 5869).
- **Argon2id** — passwort-hashing-Funktion, OWASP-Empfehlung für 2024.
- **KAT** — Known-Answer-Test: Vorberechnete Input/Output-Paare aus der Referenz-
  Implementierung eines Standards, dienen zur Konformitätsprüfung.
