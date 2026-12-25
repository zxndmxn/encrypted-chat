# encrypted-chat

A private chat between two people, in two terminals, on the same network.
No accounts, no server, no telemetry, and no chat history written to disk.

> **This has not been professionally audited.** It is a small learning project.
> Do not rely on it where a mistake could hurt someone.

## Install

Linux amd64. Download the binary and `SHA256SUMS` from the
[release](https://github.com/zxndmxn/encrypted-chat/releases/tag/v0.3.0), then:

```bash
sha256sum -c SHA256SUMS
install -m 755 encrypted-chat-linux-amd64 ~/.local/bin/encrypted-chat
```

Or from a checkout: `go build`.

**Updating from v0.1 or v0.2:** both people need v0.3. It does not talk to
older versions. Your keys, saved peers and fingerprints stay the same.

## Use

One person listens, the other connects. Each gives the other a name.

```bash
# Sam's computer
encrypted-chat listen --peer alex                # port 7777; change with --addr

# Alex's computer
encrypted-chat connect --peer sam 192.0.2.10:7777
```

The listener's firewall must allow the port.

The first time, both screens show two fingerprints:

```
*** YOUR fingerprint:  5AEB 7DAA 390E A039 99AA 7860 BB97 2DCA
*** THEIR fingerprint: F049 0148 7D7B 63C0 DB1C B12B 4932 7401
```

**Compare them in person or by phone**, then type `yes`. Your "theirs" must be
their "yours". If you skip this, someone in the middle could read everything.

After that, type to chat. `/quit`, Ctrl-D or Ctrl-C leaves.

| Command | What it does |
|---|---|
| `id` | show your fingerprint |
| `listen --peer NAME [--addr :7777]` | wait for NAME |
| `connect --peer NAME HOST:PORT` | connect to NAME |
| `forget NAME` | remove NAME's saved key |
| `version` | show the version |

Exit codes: `0` ok, `1` error, `2` usage, `3` key changed or not accepted,
`4` connection lost.

### If you see the key warning

A saved name showed up with a different key, and the connection was closed.
Ask that person, in person or by phone, whether they really have a new key.
Only then run `encrypted-chat forget NAME` and verify again.

## How it works

- First the connecting side sends a version byte and a fresh ML-KEM-768
  (FIPS 203) public key, and the listener replies with a ciphertext, using Go's `crypto/mlkem`.
- Then `Noise_XXpsk0_25519_ChaChaPoly_SHA256` from
  [flynn/noise](https://github.com/flynn/noise), with the ML-KEM secret as the
  pre-shared key and both ML-KEM messages in the prologue. No homemade
  cryptography.
- ML-KEM keys are new for every session and never saved. There is no option to
  turn this off and no fallback.
- A fingerprint is the first 128 bits of a SHA-256 hash of a long-term public key.
- Saved keys belong to the name you chose, not to an IP address.
- Messages are padded to steps of 256 bytes and limited to 4096 bytes. A line
  typed or pasted at a terminal is limited to 4094, because the terminal itself
  cuts longer lines. Too long is refused, never sent cut short.
- Control characters and text-direction overrides in received text are shown as
  `�`, so a message cannot drive your terminal.
- Keepalives every 15 seconds; a session silent for 45 seconds is dropped.
- A listener keeps listening when a stranger fails, is refused or sits idle.
- On disk, in your config folder (or `$ENCRYPTED_CHAT_DIR`): your private key
  and the public keys you verified, readable only by you. A key file that is a
  link or open to others is refused, and a key is never overwritten.

## Quantum computers

**Recorded chats are protected against future quantum computers as long as
ML-KEM or X25519 holds.** Someone who records a chat today has to break both.

**A recording also hides both long-term public keys.** The ML-KEM secret is
mixed in before anything is encrypted (`psk0`), so the same two locks cover the
keys as cover the text. Without this, a future quantum computer could read the
keys from a recording, work out the private keys and pose as you.

**It does not hide a listener's key from someone who connects to it.** Anyone
who can reach the port can run the exchange with their own ML-KEM key and learn
the listener's long-term public key.

**Proving who you are is not post-quantum.** It still uses X25519 only, so a
large quantum computer that has your public key could pose as you.

## What it does not protect against

- Skipping the fingerprint comparison.
- A compromised computer at either end.
- A stolen key file: the thief can pose as you. It has **no passphrase**.
  Past chats stay unreadable, because each session uses fresh keys.
- Metadata: others can see who connects, when, and roughly how much is sent.
- Blocking: someone on the path can cut or stall the chat.
- Flooding: many machines at once can keep a listener busy. Before you have
  verified your peer, strangers can also keep prompting you to verify them.
- Probing: anyone who can reach the port can learn the listener's public key.
  A connecting side that finds a changed key has already shown its own.
- What stays on screen: terminal logs, screenshots, or the other person.
- A verified peer: they could pad a message so it wraps and looks like a line
  from the program. Real chat text always starts with their name.
- A future quantum computer impersonating you, if it gets your public key some
  other way, such as by connecting to you while you listen (see above).

Use it only on systems and networks you own or are authorized to use.

## Test

```bash
go test -race ./...
```

The tests cover replayed, reordered, reflected, altered, cut-off and oversized
messages, altered handshakes, two-way key changes, two connections at once,
strangers holding a listener, terminal escape codes and a silent peer. For the
ML-KEM exchange they also cover a changed or swapped public key and ciphertext,
wrong sizes, a cut-off or stalled exchange, older peers, a mismatched secret and
an attacker who has a recording and has broken X25519.
