
[![Readme Card](https://github-readme-stats-fast.vercel.app/api/pin/?username=cyclone-github&repo=hashgen&theme=gruvbox)](https://github.com/cyclone-github/hashgen/)

[![GitHub issues](https://img.shields.io/github/issues/cyclone-github/hashgen.svg)](https://github.com/cyclone-github/hashgen/issues)
[![License](https://img.shields.io/github/license/cyclone-github/hashgen.svg)](LICENSE)
[![GitHub release](https://img.shields.io/github/release/cyclone-github/hashgen.svg)](https://github.com/cyclone-github/hashgen/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/cyclone-github/hashgen.svg)](https://pkg.go.dev/github.com/cyclone-github/hashgen)
[![CI](https://github.com/cyclone-github/hashgen/actions/workflows/deps-ci.yml/badge.svg?branch=main)](https://github.com/cyclone-github/hashgen/actions/workflows/deps-ci.yml)

# hashgen - Cyclone's hash generator

Hashgen is a high-performance, multithreaded CLI hash generator written in Go, supporting 130+ hashing, encoding, checksum and cryptographic functions.

```
$ hashgen -m md5 -w rockyou.txt -b
2026/08/18 18:26:09 Starting...
2026/08/18 18:26:09 Processing file: /media/ramdisk/rockyou.txt
2026/08/18 18:26:09 Hash function: 0
2026/08/18 18:26:09 CPU Threads: 16
2026/08/18 18:26:10 Finished processing 14344391 lines in 0.443 sec (32.346 M lines/sec)
```

Hashgen has a top recorded hashrate of 32.346 million md5/sec on the test rig's Ryzen 7 3700X CPU. (see benchmarks) Much faster hashrates have been seen on newer / faster CPUs.

Hashgen can be cross-compiled for Linux, Raspberry Pi, Windows & Mac, although testing and compiling is mainly done on Debian Linux.

To use hashgen, simply specify your hash mode, wordlist input and optional output file.


## Installation

Hashgen can be downloaded as a ready-to-use executable or compiled from source code using Go.

### Option 1: Download the latest release (recommended for most users)

Download: https://github.com/cyclone-github/hashgen/releases/latest

### Option 2: Install the latest stable release using Go

If you have Go installed, the following command will automatically download, compile and install the latest stable release of hashgen.

```bash
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/hashgen@latest
```

### Option 3: Install the latest development version using Go

If you want the newest features and improvements before they are officially released, use the following command to download, compile and install hashgen directly from the repository's main branch.

```bash
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/hashgen@main
```

### Features:

- High-performance, multithreaded CPU hash generation
- Maintains original input order [PR 10](https://github.com/cyclone-github/hashgen/pull/10)
- Supports 130+ modes/functions (see list below)
- Supports hashcat-compatible hash modes and named aliases
- Encode / decode base64, base58, base32
- Hex / dehex wordlists
- Supports ASCII, UTF-8 and $HEX[] input
- Supports UTF-8 (default) or $HEX[] output
- Supports multiple salted modes with automatic salt generation
- Supports HMAC, KDF, scrypt, bcrypt, Linux shadow modes, checksums, Morse code, etc
- Supports configurable CPU threads, bcrypt cost and PBKDF2 iterations
- Supports stdin / stdout for piping into other CLI tools
- Supports hash:plain output
- Built-in benchmark mode

### Usage Examples:

| Usage | Command Line |
|-----------|-----------|
| Read wordlist.txt, hash to MD5 and write to output.txt | `hashgen -m md5 -w wordlist.txt -o output.txt` |
| Pipe wordlist into hashgen and write to stdout | `cat wordlist.txt \| hashgen -m md5` |
| Generate hashes using hashcat mode 1000 (NTLM) | `hashgen -m 1000 -w wordlist.txt` |
| Decode $HEX[] wordlist to plaintext | `hashgen -m plaintext -w hex_wordlist.txt` |
| Convert wordlist to $HEX[] | `hashgen -m hex -w wordlist.txt` |
| Output hash:plain | `hashgen -m md5 -w wordlist.txt -hashplain` |
| Generate bcrypt hashes with cost 12 | `hashgen -m bcrypt -w wordlist.txt -cost 12` |
| Generate PBKDF2-SHA256 hashes with 100,000 iterations | `hashgen -m pbkdf2sha256 -w wordlist.txt -i 100000` |
| Generate hashes using 8 CPU threads | `hashgen -m sha256 -w wordlist.txt -t 8` |
| Benchmark MD5 | `hashgen -m md5 -w wordlist.txt -b` |

### Supported Options:

| Flag | Description |
|-----------|-----------|
| -m | Hash mode / function (named mode or supported hashcat mode number) |
| -w | Input wordlist (defaults to stdin when omitted) |
| -t | Number of CPU threads (default: all available CPU threads) |
| -o | Output file (defaults to stdout when omitted) |
| -b | Benchmark mode (disables hash output) |
| -i | PBKDF2 iterations (default: 1000; PBKDF2 modes only) |
| -cost | Bcrypt cost factor (default: 10; range: 4-31) |
| -hashplain | Generates hash:plain pairs |
| -help | Displays help menu |
| -version | Displays version information |

### Supported Functions:

| Function: | Hashcat Mode: |
|-----------------|----------------|
| **`Plaintext & Encoding`** | |
| plaintext/dehex | 99999 (decode $HEX[]) |
| hex | (encode to $HEX[]) |
| base32decode | |
| base32encode | |
| base58decode | |
| base58encode | |
| base64decode | |
| base64encode | |
| morsecode | (ITU-R M.1677-1) |
| morsedecode | (ITU-R M.1677-1) |
| | |
| **`Checksums`** | |
| crc32 | |
| 11500 | (CRC32 Hashcat format) |
| crc64 | |
| | |
| **`MDx`** | |
| md4 | 900 |
| md5 | 0 |
| halfmd5 | 5100 |
| md5passsalt | 10 |
| md5saltpass | 20 |
| md5utf16passsalt | 30 |
| md5utf16saltpass | 40 |
| hmacmd5pass | 50 |
| hmacmd5salt | 60 |
| md5utf16le | 70 |
| md5md5 | 2600 |
| 3500 | (md5(md5(md5($pass)))) |
| 4300 | (md5(strtoupper(md5($pass)))) |
| 4400 | (md5(sha1($pass))) |
| 32800 | (md5(sha1(md5($pass)))) |
| | |
| **`MD6`** | |
| md6128 | 40168 |
| md6224 | |
| md6256 | 34600 |
| md6384 | |
| md6512 | 40170 |
| | |
| **`SHA1`** | |
| sha1 | 100 |
| ldapsha | 101 (Netscape LDAP {SHA}) |
| sha1passsalt | 110 |
| ssha | 111 (NSLDAPS SSHA-1) |
| sha1saltpass | 120 |
| sha1utf16passsalt | 130 |
| sha1utf16saltpass | 140 |
| hmacsha1pass | 150 |
| hmacsha1salt | 160 |
| sha1utf16le | 170 |
| sha1sha1 | 4500 |
| 4700 | (sha1(md5($pass))) |
| 18500, 40039 | (sha1(md5(md5($pass)))) |
| sha1md5sha1 | (sha1(md5(sha1($pass)))) |
| | |
| **`SHA2`** | |
| sha224 | 1300 |
| sha224passsalt | 1310, 40009 |
| sha224saltpass | 1320, 40010 |
| 34400, 40076 | (sha224(sha224($pass))) |
| 34500, 40077 | (sha224(sha1($pass))) |
| sha256 | 1400 |
| sha256passsalt | 1410 |
| ssha256 | 1411 (LDAP {SSHA256}) |
| sha256saltpass | 1420 |
| sha256utf16passsalt | 1430 |
| sha256utf16saltpass | 1440 |
| hmacsha256pass | 1450 |
| hmacsha256salt | 1460 |
| sha256utf16le | 1470 |
| sha256d | 21400 |
| 20800 | (sha256(md5($pass))) |
| sha256sha1 | (sha256(sha1($pass))) |
| sha384 | 10800 |
| sha384passsalt | 10810 |
| sha384saltpass | 10820 |
| sha384utf16passsalt | 10830 |
| sha384utf16saltpass | 10840 |
| sha384utf16le | 10870 |
| sha512 | 1700 |
| sha512passsalt | 1710 |
| ssha512 | 1711 (LDAP {SSHA512}) |
| sha512saltpass | 1720 |
| sha512utf16passsalt | 1730 |
| sha512utf16saltpass | 1740 |
| hmacsha512pass | 1750 |
| hmacsha512salt | 1760 |
| sha512utf16le | 1770 |
| sha512d | 21000 |
| sha512224 | |
| sha512256 | |
| | |
| **`SHA3`** | |
| sha3224 | 17300 |
| sha3256 | 17400 |
| sha3384 | 17500 |
| sha3512 | 17600 |
| shake128-256 | |
| shake256-512 | |
| | |
| **`Keccak`** | |
| keccak224 | 17700 |
| keccak256 | 17800 |
| keccak384 | 17900 |
| keccak512 | 18000 |
| | |
| **`BLAKE2`** | |
| blake2s256 | |
| 31000 | (BLAKE2s-256 $BLAKE2$ format) |
| hmacblake2spass | 33300, 40072 |
| blake2b256 | |
| 34800 | (BLAKE2b-256 $BLAKE2$ format) |
| blake2b256passsalt | 34810 |
| blake2b256saltpass | 34820 |
| blake2b384 | |
| blake2b512 | |
| 600 | (BLAKE2b-512 $BLAKE2$ format) |
| blake2b512passsalt | 610 |
| blake2b512saltpass | 620 |
| | |
| **`Other Hashes`** | |
| ntlm | 1000 (Windows NT) |
| mysql323 | 200 |
| mysql4/mysql5 | 300 |
| ripemd160 | 6000 |
| hash160 | (RIPEMD160(SHA256($pass))) |
| sm3 | 31100 |
| hmacripemd160pass | 6050, 40013 |
| hmacripemd160salt | 6060, 40014 |
| | |
| **`Streebog / GOST R 34.11-2012`** | |
| streebog256 | 11700 |
| hmacstreebog256pass | 11750, 40027 |
| hmacstreebog256salt | 11760, 40028 |
| streebog512 | 11800 |
| hmacstreebog512pass | 11850, 40029 |
| hmacstreebog512salt | 11860, 40030 |
| | |
| **`Crypt / KDF`** | |
| argon2id | 34000 |
| bcrypt | 3200 |
| bcryptmd5 | 25600 |
| bcryptsha1 | 25800 |
| bcryptsha512 | 28400 |
| bcryptsha256 | 30600 |
| wpbcrypt | 35500 (WordPress bcrypt-HMAC-SHA384) |
| md5crypt | 500 (Linux shadow $1$) |
| sha1crypt | 15100, 40038 (NetBSD/Juniper SHA1 crypt) |
| sha256crypt | 7400 (Linux shadow $5$) |
| sha512crypt | 1800 (Linux shadow $6$) |
| sm3crypt | 35100 (Unix $sm3$) |
| phpass/phpbb3 | 400 ($P$ / $H$) |
| scrypt | 8900 |
| pbkdf2sha256 | 10900, 40024 |
| pbkdf2md5 | 11900, 40031 |
| pbkdf2sha1 | 12000, 40032 |
| pbkdf2sha512 | 12100, 40034 |
| yescrypt | 36100 (Linux shadow $y$) |
| gostyescrypt | 36200 (Linux shadow $gy$) |
| cmiyc | (KoreLogic CMIYC 2026 contest algorithm) |

Both named modes and their corresponding supported hashcat mode numbers can be used with the `-m` flag.

### Benchmarks:

To benchmark a supported mode, use the `-b` flag:

```bash
hashgen -m md5 -w rockyou.txt -b
```

Additional benchmarks:

- https://github.com/cyclone-github/hashgen-testing/tree/main/benchmarks

In addition to hashgen (Go), I have also written hashgen in Python, PHP, C and Rust, although Rust and C need a lot of work to unlock their full performance potential. If you speak C or Rust, I'd be curious to see how fast you can push hashgen. :)

- https://github.com/cyclone-github/hashgen-testing

### Compile from source:

Requirements:

- Git
- Go (see [go.mod](go.mod) for the current minimum Go version)

```bash
git clone https://github.com/cyclone-github/hashgen.git
cd hashgen
go build -trimpath -ldflags="-s -w" -o hashgen .
```

To compile and install hashgen to `$GOBIN` or `$GOPATH/bin`:

```bash
go install -trimpath -ldflags="-s -w" .
```

Compile from source code how-to:

- https://github.com/cyclone-github/scripts/blob/main/intro_to_go.txt

### Changelog:

- https://github.com/cyclone-github/hashgen/blob/main/CHANGELOG.md

### Related Projects:

- [base58](https://github.com/cyclone-github/base58) - Lightweight, high-performance Base58 implementation in pure Go
- [md6](https://github.com/cyclone-github/md6) - Pure Go implementation of the MD6 hash algorithm
- [spider](https://github.com/cyclone-github/spider) - High-performance web crawler and local wordlist processor
- [pcfg-go](https://github.com/cyclone-github/pcfg-go) - High-performance PCFG password generator and trainer written in pure Go
- [wordlist](https://github.com/cyclone-github/wordlist) - Collection of password recovery wordlists
- [yescrypt_crack](https://github.com/cyclone-github/yescrypt_crack) - Yescrypt hash cracker with CPU and OpenCL GPU support
- [argon_cracker](https://github.com/cyclone-github/argon_cracker) - Argon2id hash cracker
- [hashgen-testing](https://github.com/cyclone-github/hashgen-testing) - Experimental implementations and benchmarks of hashgen in various programming languages

### Mentions:

- Go Package Documentation: https://pkg.go.dev/github.com/cyclone-github/hashgen
- hashcat wiki: https://hashcat.net/wiki/
- hashkiller forum: https://forum.hashkiller.io/index.php?threads/cyclone-hashgen.63140/
- hashpwn forum: https://forum.hashpwn.net/post/89
- MajorGeeks: https://www.majorgeeks.com/files/details/hashgen.html
- Softpedia: https://www.softpedia.com/get/System/File-Management/hashgen-go.shtml

### License:

See [LICENSE](LICENSE) for licensing information.

### Thoughts:

- Why write hashgen? Hashgen is nothing new (to me) as this project started several years ago while needing a way to quickly convert wordlists to MD5 or SHA1 on a Linux terminal. Several versions of hashgen have been written over the years in several languages: Python, PHP, Go, C and Rust. While the actively maintained version is hashgen (Go), which offers enhanced features and superior performance, the "hashgen-testing" repository linked below contains testing versions of hashgen in different programming languages:
  - https://github.com/cyclone-github/hashgen-testing
- Why write hashgen in Go instead of xyz language? I did this to push my Go coding skills while also seeing how fast I could push Go.
- When I realized hashgen (Go) was competitively fast compared to other publicly available hash generators, I decided to publish hashgen's code and binaries for others to use. I've really enjoyed this project and I hope you find it useful.
- If you found hashgen to be helpful, please consider giving this repository a star!
