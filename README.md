# picoCTF — PowerAnalysis: Part 1

| Field         | Details                          |
|---------------|----------------------------------|
| **CTF**       | picoCTF                          |
| **Challenge** | PowerAnalysis: Part 1            |
| **Category**  | Cryptography                     |
| **Difficulty**| Hard                             |
| **Tags**      | `aes` `side-channel` `cpa` `power-analysis` `cryptography` `picoctf` `ctf` `writeup` |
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

## 📂 Files

| File | Description |
|------|-------------|
| [`picopower.py`](./picopower.py) | Online exploit — connects to live oracle, collects 300 traces, runs CPA |
| [`solve_cpa.py`](./solve_cpa.py) | Offline solver — uses pre-collected traces from `traces.zip` to run CPA |
| [`traces.zip`](./traces.zip) | 100 pre-collected power traces (each with plaintext + power samples) |

---

## 🪜 Step-by-Step Solution

### Step 1 — Understand the Oracle

Connect to the challenge server. It accepts a hex-encoded 16-byte plaintext and returns a list of power measurements:

```
Plaintext: 26e2a2785115274e86fd248483e5de06
Power trace: [86, 39, 46, 68, 112, 133, ...]
```

Each value in the trace represents simulated power consumption at a specific clock cycle during AES encryption. The key insight: **power consumption depends on the data being processed**, and by design leaks `HW(Sbox[pt[i] ^ key[i]])`.

---

### Step 2 — Collect Power Traces

Send many random plaintexts to the server and record each `(plaintext, trace)` pair. More traces = stronger signal.

```python
for i in range(300):
    pt = bytes(random.randrange(256) for _ in range(16))
    trace = get_trace(pt)   # connects to server, returns numpy array
    plaintexts[i] = pt
    traces[i] = trace
```

> For the **offline approach**, the 100 pre-collected traces in `traces.zip` are used instead — no server needed.

---

### Step 3 — Build the Power Model (Hamming Weight)

For each of the 16 key bytes, and for each of the 256 possible key byte guesses, compute the **predicted power** under the assumption that the device leaks `HW(Sbox[pt ⊕ k])`:

```python
Sbox = [0x63, 0x7c, 0x77, ...]  # AES S-box (256 entries)

def hamming_weight(n):
    return bin(n).count('1')

# For key byte index `byte_idx` and guess `k_guess`:
predictions = [
    hamming_weight(Sbox[pt[byte_idx] ^ k_guess])
    for pt in plaintexts
]
```

This gives a vector of length N (one value per trace), representing the predicted power if `k_guess` is correct.

---

### Step 4 — Pearson Correlation Attack

Compute the **Pearson correlation** between the predictions and each time sample column across all traces:

```python
for t_col in range(traces.shape[1]):
    corr = np.corrcoef(predictions, traces[:, t_col])[0, 1]
```

The correct key guess will be **highly correlated** with the actual measurements at the time sample where `Sbox[pt ^ key]` is computed. Track the **maximum correlation** across all time samples:

```python
max_corr = max(abs(corr) for all time samples)
```

---

### Step 5 — Pick the Best Key Guess

Repeat Step 3–4 for all 256 key byte guesses. The guess with the **highest max correlation** is the correct key byte:

```python
best_k = argmax over k_guess of max_corr(k_guess)
```

Repeat independently for all 16 key bytes to recover the full 128-bit AES key.

---

### Step 6 — Construct the Flag

Concatenate the 16 recovered bytes as a hex string and wrap in the flag format:

```python
key_hex = recovered_key.hex()
print(f"picoCTF{{{key_hex}}}")
```

**Result:**
```
[+] Recovered Key: de3b02ab2395f6fddea6120df3681e4e
[+] Flag: picoCTF{de3b02ab2395f6fddea6120df3681e4e}
```

---

## 🚀 Usage

### Option A — Offline (pre-collected traces, no server needed)
```bash
pip install numpy
python3 solve_cpa.py
```

### Option B — Online (live server)
```bash
pip install numpy pwntools

# Edit picopower.py: set PORT to your active instance port
python3 picopower.py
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
