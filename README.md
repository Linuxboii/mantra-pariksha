# mantra-pariksha

Offline password strength auditor: pattern-aware entropy, crack-time estimates, an optional Have I Been Pwned check that never sends your password, and a passphrase generator.

## The name

*Mantra parīkṣā* (मन्त्र परीक्षा) is Sanskrit for "test of the secret word".

- **mantra** (मन्त्र): a sacred formula or spell, traditionally kept secret and passed only to those meant to hold it.
- **parīkṣā** (परीक्षा): an examination, a trial, a test.

A password is a modern mantra: a secret word that opens something. This tool puts it to the test, estimating how long it would hold out against guessing and whether it has already leaked.

## Features

- **Hidden input by default** - the password is read with `getpass` and never echoed. Matched fragments are masked unless you pass `--show`.
- **Two entropy figures**:
  - *naive* - `length x log2(character pool)`, what most strength meters show;
  - *pattern* - an estimate of the guesses an attacker actually needs, found by covering the password with the cheapest combination of known patterns (similar in spirit to zxcvbn).
- **Pattern detection**
  - top 1000 common passwords (bundled), including reversed and l33t-speak variants (`p@55w0rd`, `dr4g0n`)
  - English words (EFF wordlist)
  - keyboard walks on QWERTY (`qwerty`, `1qaz2wsx`, `zxcvbn`), with turn counting
  - sequences (`abcd`, `6789`, `zyxw`)
  - repeats (`aaaa`, `abcabc`)
  - dates (`15081990`, `1990-08-15`, `08/15/90`) and years
- **Crack-time estimates** for five attacker models, from a rate-limited web login (100 guesses/hour) to a cracking cluster against fast unsalted hashes (10^12 guesses/s).
- **Breach check (`--breach`)** against Have I Been Pwned's Pwned Passwords range API using k-anonymity: only the first 5 hex characters of the SHA-1 hash are sent, the match is done locally, and response padding is requested.
- **Passphrase generator** using Python's `secrets` CSPRNG and the EFF large wordlist (12.9 bits per word).
- `--json` output, `--no-color`, and exit code `1` for weak or breached passwords so it can be used in scripts.
- Python 3.10+ standard library only.

## Install

```sh
git clone https://github.com/Linuxboii/mantra-pariksha
cd mantra-pariksha
pip install .
```

Or run from the checkout with `python -m mantra_pariksha`.

## Usage

```sh
mantra-pariksha                    # prompt (hidden) and audit
mantra-pariksha audit --breach     # also check Have I Been Pwned
mantra-pariksha audit --json       # machine-readable
mantra-pariksha audit --stdin < candidates.txt   # one password per line
mantra-pariksha generate           # 6-word passphrase
mantra-pariksha generate -w 8 -n 3 --capitalize --digit
```

`audit` exits `0` if the score is at least `--min-score` (default 3, "strong") and the password was not found in a breach, `1` otherwise, `2` on input errors.

### Sample output

```
$ mantra-pariksha audit --show
Password to audit (input hidden):
[############........] FAIR (2/4)
  length            11
  character sets    lowercase, uppercase, digits, symbols
  naive entropy     72.3 bits
  pattern entropy   20.2 bits  (~10^6.1 guesses)

  patterns found
    dictionary  chars 1-6    common password #155  'Summer'
    year        chars 7-10   year  '2024'

  estimated time to crack
    online, throttled    8 months             web login with rate limiting (100 guesses/hour)
    online, unthrottled  16 hours             no rate limiting (10 guesses/s)
    offline, slow hash   59 seconds           bcrypt/scrypt/Argon2, one GPU (10k guesses/s)
    offline, fast hash   instant              unsalted MD5/SHA-1 on a GPU rig (10B guesses/s)
    offline, cluster     instant              large cracking cluster, fast hash (1T guesses/s)

  suggestions
    - Contains a common password; word lists are tried before anything else.
    - Avoid dates and years, especially ones tied to you.
    - Use at least 12-16 characters; length beats complexity.
    - Try 'mantra-pariksha generate' for a random passphrase, and use a password manager.
```

That is `Summer2024!`: 72 bits by the naive formula, about 20 bits in practice.

Breach check on a famously bad password:

```
$ printf 'password\n' | mantra-pariksha audit --stdin --breach
[####................] VERY WEAK (0/4)
  ...
  pattern entropy   1.6 bits  (~10^0.5 guesses)
  breaches          seen 52,373,976 times in known breaches
```

Passphrases:

```
$ mantra-pariksha generate -n 2
pectin-gentile-sighing-keep-tarmac-detract
sharpie-unsubtle-shown-flashy-overripe-endanger
(77.5 bits of entropy each; 6 words from the EFF 7776-word list)
```

## Privacy

Without `--breach` nothing leaves your machine. With `--breach`, one HTTPS request is made to `api.pwnedpasswords.com/range/<5 hex chars>`. Passwords are never written to disk or logs. Audit only passwords that are yours or that you are authorized to review.

## How the estimate works

Every match gets a guess count (e.g. a common password's rank, `starting keys x length x branching^turns` for a keyboard walk, `365 x years` for a date). Characters not covered by any match are brute-forced over the password's character pool. A dynamic program picks the cheapest cover; its total is the guess count, and crack time is half that divided by the attacker's rate. Scores follow zxcvbn's thresholds: <10^3, <10^6, <10^8, <10^10, beyond.

These are estimates, not guarantees: a targeted attacker who knows you can do better than any generic model.

## Tests

```sh
python -m unittest
```

Tests never touch the network; the HIBP fetch is injected.

## Data and license

- `mantra_pariksha/data/common_passwords.txt` - top 1000 passwords from [SecLists](https://github.com/danielmiessler/SecLists) (`Pwdb_top-1000.txt`, MIT).
- `mantra_pariksha/data/eff_large_wordlist.txt` - [EFF large wordlist](https://www.eff.org/dice) (CC BY 3.0).

Code is MIT - see [LICENSE](LICENSE).
