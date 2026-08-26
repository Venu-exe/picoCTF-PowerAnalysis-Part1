# picoCTF — PowerAnalysis: Part 1

| Field         | Details                          |
|---------------|----------------------------------|
| **CTF**       | picoCTF                          |
| **Challenge** | PowerAnalysis: Part 1            |
| **Category**  | Cryptography                     |
| **Difficulty**| Hard                             |
| **Tags**      | AES, Side-Channel, CPA, SCA      |
| **Flag**      | `picoCTF{de3b02ab2395f6fddea6120df3681e4e}` |

---

## 🧠 Challenge Overview

This challenge presents a remote AES encryption oracle that leaks **power consumption traces** alongside each encryption. The goal is to recover the **secret AES key** by performing a **Correlation Power Analysis (CPA)** attack — a real-world side-channel attack used against hardware cryptographic implementations.

> The server accepts a 16-byte plaintext (in hex) and returns a power trace — a series of floating-point values representing simulated power consumption during AES encryption.

---

## 🔍 Vulnerability

**Side-Channel Attack (SCA) via Correlation Power Analysis**

AES encryption internally computes:
```
intermediate = Sbox[plaintext[i] XOR key[i]]
```

The power consumption (Hamming Weight of the intermediate value) leaks information about the key. By collecting many traces with different plaintexts and correlating them with predicted power models for each key hypothesis, we can statistically recover each key byte independently.

---

## 🛠️ Solution Approach

Two scripts are provided for two different workflows:

### Option A — Online (Live Oracle): `picopower.py`
Connects to the remote server, collects **300 fresh traces**, and performs CPA in one shot.

### Option B — Offline (Pre-collected Traces): `solve_cpa.py`
Uses the **100 pre-collected traces** in `traces.zip` to perform CPA without needing a live server connection. This is useful when the challenge instance has expired.

---

### CPA Algorithm (both scripts)

#### Step 1 — Collect / Load Power Traces
- Each trace file contains a plaintext (hex) and a power trace (list of floats)
- Format: `Plaintext: <hex>\nPower trace: [v1, v2, ...]`

#### Step 2 — Correlation Power Analysis
For each of the 16 AES key bytes:
1. Guess all 256 possible key byte values
2. Compute the **predicted power** for each trace using the Hamming Weight model:
   ```
   prediction = HW(Sbox[plaintext[byte_idx] XOR key_guess])
   ```
3. Compute **Pearson correlation** between predictions and each time sample across all traces
4. The key guess with the **highest maximum correlation** wins

#### Step 3 — Reconstruct Flag
```
Flag: picoCTF{<recovered_16_byte_key_in_hex>}
```

---

## 📂 Files

| File | Description |
|------|-------------|
| [`picopower.py`](./picopower.py) | Online exploit — connects to live oracle, collects 300 traces, runs CPA |
| [`solve_cpa.py`](./solve_cpa.py) | Offline solver — uses pre-collected traces from `traces.zip` to run CPA |
| [`traces.zip`](./traces.zip) | 100 pre-collected power traces (each with plaintext + power samples) |

---

## 🚀 Usage

### Online (live server)
```bash
# Install dependencies
pip install numpy pwntools

# Update PORT in picopower.py to match your active instance
# PORT = <your_port>

python3 picopower.py
```

### Offline (pre-collected traces)
```bash
# Install dependencies
pip install numpy

# Run the offline solver
python3 solve_cpa.py
```

**Expected output (offline solver):**
```
[*] Loading 100 traces...
[*] Traces shape: (100, 2666)
[*] Plaintexts shape: (100, 16)
[*] Performing Correlation Power Analysis...
    Byte  1/16: 0xde (max corr: 0.5516)
    Byte  2/16: 0x3b (max corr: 0.6271)
    Byte  3/16: 0x02 (max corr: 0.6332)
    Byte  4/16: 0xab (max corr: 0.6142)
    Byte  5/16: 0x23 (max corr: 0.5960)
    Byte  6/16: 0x95 (max corr: 0.5773)
    Byte  7/16: 0xf6 (max corr: 0.5983)
    Byte  8/16: 0xfd (max corr: 0.5637)
    Byte  9/16: 0xde (max corr: 0.5970)
    Byte 10/16: 0xa6 (max corr: 0.6378)
    Byte 11/16: 0x12 (max corr: 0.6090)
    Byte 12/16: 0x0d (max corr: 0.6699)
    Byte 13/16: 0xf3 (max corr: 0.6416)
    Byte 14/16: 0x68 (max corr: 0.6087)
    Byte 15/16: 0x1e (max corr: 0.6491)
    Byte 16/16: 0x4e (max corr: 0.5999)

[+] Recovered Key: de3b02ab2395f6fddea6120df3681e4e
[+] Flag: picoCTF{de3b02ab2395f6fddea6120df3681e4e}
```

---

## 📖 Key Concepts

### AES SubBytes (S-box)
The AES S-box is a non-linear substitution step. During `AddRoundKey + SubBytes`, the intermediate value `Sbox[pt[i] ^ k[i]]` is computed, and its Hamming Weight correlates with power consumption in real hardware.

### Hamming Weight Power Model
```
HW(x) = popcount(x)  # number of set bits
```
A higher Hamming Weight → more transistors switching → more power drawn.

### Pearson Correlation
```
corr(X, Y) = Cov(X,Y) / (σ_X · σ_Y)
```
A correlation close to ±1 indicates that our key guess matches the actual key byte.

### Why does 100 traces work offline?
The pre-collected traces have good signal quality (max correlations consistently 0.55–0.67), meaning the power model aligns closely with actual measurements. In noisier scenarios, more traces (200–500) are needed.

---

## 🧩 Tools & Libraries

| Tool | Purpose |
|------|---------|
| `numpy` | Efficient trace array operations & Pearson correlation |
| `pwntools` | Remote connection to the oracle server (online mode only) |
| `re` | Parsing the floating-point trace values |

---

## 🏁 Flag

```
picoCTF{de3b02ab2395f6fddea6120df3681e4e}
```

---

*Solved as part of picoCTF — Cryptography track.*
