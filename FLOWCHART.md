# Clavis — Flowcharts

## 1. Login / Create account → Unlock vault

```mermaid
flowchart TD
    A[Open Clavis over HTTPS] --> B{Has an account?}
    B -->|Create account| C[Enter name, email, master password 10+ chars]
    C --> D[Browser: random salt + PBKDF2 600k rounds<br/>derive master key]
    D --> E[Browser: verifier + random vault key<br/>+ ECDH identity keypair]
    E --> F[POST /api/auth/register<br/>wrapped keys only — never the password]
    F --> G[Server stores salt, verifier,<br/>wrapped vault key, public key]
    G --> H[Server returns session token]
    H --> I[Browser creates EMPTY vault<br/>encrypts AES-256-GCM]
    I --> J[PUT /api/vault<br/>ciphertext blob saved]
    J --> K[Dashboard]
    B -->|Log in| L[Enter email + master password]
    L --> M[POST /api/auth/prelogin → get salt]
    M --> N[Browser derives same master key]
    N --> O[POST /api/auth/login with verifier]
    O --> P{Verifier matches?}
    P -->|No| L
    P -->|Yes| Q[Server returns token + wrapped keys]
    Q --> R[Browser unwraps vault key + private key]
    R --> S[GET /api/vault → decrypt blob locally]
    S --> K
```

## 2. Daily use, sync & auto-lock

```mermaid
flowchart TD
    A[Dashboard — vault decrypted in browser memory] --> B[Search / filter / view / copy]
    B --> C[Add or edit an item]
    C --> D[Mark changed]
    D --> E[Wait 350ms debounce]
    E --> F[Re-encrypt whole vault with vault key]
    F --> G[PUT /api/vault → Postgres or file]
    G --> A
    A --> H{Any tap or keypress<br/>within 5 minutes?}
    H -->|Yes| A
    H -->|No| I[Auto-lock: wipe keys/token from memory]
    I --> J[Login screen]
    A -->|Refresh / close tab| I
    J --> A
```

Server side of every `/api/*` request (Vercel function or local server):

```mermaid
flowchart LR
    R[Request] --> L[Load full state from storage]
    L --> T{payload.data}
    T --> AUTH[Check session token hash]
    AUTH --> ACT[Read or mutate state]
    ACT --> SAVE[Save state — awaited before response ends]
    SAVE --> RESP[JSON response]
```

## 3. Family sharing

```mermaid
flowchart TD
    A[Owner logged in] --> B[Add contact with their Clavis email]
    B --> C{They have an account?}
    C -->|No| B
    C -->|Yes| D[Owner: ECDH owner-private + member-public<br/>→ HKDF → wrap vault key]
    D --> E[POST /api/family/shares<br/>server stores wrapped key only]
    A2[Member logs in] --> F[Family view: incoming share]
    F --> G[Member: ECDH member-private + owner-public<br/>→ unwrap vault key]
    G --> H[GET shared-vault — server checks share exists]
    H --> I[Decrypt locally → read-only preview<br/>of items marked Shared with family]
```

## 4. Legacy hand-over & time capsules

```mermaid
flowchart TD
    subgraph Legacy
        A[Owner sets trusted email + inactive days] --> B[Wrap vault key for trusted person via ECDH]
        B --> C[POST /api/legacy — server stores wrapped key + deadline]
        C --> D{Owner logs in or taps<br/>I’m here?}
        D -->|Yes| E[Heartbeat: deadline moves forward]
        E --> D
        D -->|Deadline passes| F[Trusted person claims]
        F --> G{Server check: trusted + past deadline?}
        G -->|No| H[403 blocked]
        G -->|Yes| I[Wrapped key released → trusted unwraps<br/>→ emergency vault preview]
    end
    subgraph Capsule
        J[Write capsule message + future date] --> K[Random capsule key encrypts message]
        K --> L[Send key + ciphertext to server over HTTPS]
        L --> M[Server SEALS key with server secret<br/>releases only at unlock time]
        M --> N{Now >= unlock time?}
        N -->|No| O[403 still sealed]
        N -->|Yes| P[Server unseals key → owner decrypts message]
    end
```

Key idea throughout: **keys and readable data exist only in the browser.**
The server stores wrapped keys and ciphertext blobs, and checks permissions
(share exists? deadline passed? capsule due?) before releasing anything.
