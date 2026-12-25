# encrypted-chat

**A private chat between two people, in two terminals, on the same network.**

**A small learning project, not professionally audited.** Do not rely on it where a mistake could hurt someone.

<img src="docs/hero.svg" width="480" alt="Sam and Alex chat in two terminals while only scrambled bytes cross the wire between them">

No accounts, no server, no telemetry, and no chat history written to disk.

## Try it

Play both people on one computer, in two terminals:

```
ENCRYPTED_CHAT_DIR=~/chat-sam encrypted-chat listen --peer alex --addr 127.0.0.1:7777
```

```
ENCRYPTED_CHAT_DIR=~/chat-alex encrypted-chat connect --peer sam 127.0.0.1:7777
```

Sam's screen, first lines cut. Sam typed `yes` and `soup at six?`:

```
*** YOUR fingerprint:  C8CD 1174 AB08 F071 2D32 8425 EA2D 0F5E
*** THEIR fingerprint: A8DB 87EE 2480 D4D5 9753 6B9F 2D8E 4685
*** Compare both with alex in person or by phone, not through this chat.
*** Type "yes" if they match, or "no".
yes
*** saved alex
*** waiting for alex to accept you
*** connected to alex. Type to chat; /quit or Ctrl-D to leave.
soup at six?
alex> bringing bread
*** alex left the chat
```

## Install

Linux amd64. Download the binary and `SHA256SUMS` from the [release](https://github.com/zxndmxn/encrypted-chat/releases/tag/v0.3.1), then:

```
sha256sum -c SHA256SUMS
install -m 755 encrypted-chat-linux-amd64 ~/.local/bin/encrypted-chat
```

Or from a checkout: `go build`.

## Use

One person listens, the other connects. Each gives the other a name.

```
encrypted-chat listen --peer alex                   # Sam's computer
encrypted-chat connect --peer sam 192.0.2.10:7777   # Alex's computer
```

The listener's firewall must allow the port. `/quit`, Ctrl-D or Ctrl-C leaves.

**If the chat is cut** (not ended by either person), the listener waits for the same person again and takes them back without asking. Any other key is refused. The other person runs `connect` again; the listener can take up to 45 seconds to notice the cut, and refuses until it has.

**The first time, compare the fingerprints in person or by phone**, then type `yes`. Your "theirs" must be their "yours". If you skip this, someone in the middle could read everything.

## What it does not protect against

- Skipping the fingerprint comparison.
- A compromised computer at either end.
- A stolen key file: the thief can pose as you. It has **no passphrase**. Past chats stay unreadable, because each session uses fresh keys.
- Metadata: others can see who connects, when, and roughly how much is sent.
- Blocking: someone on the path can cut or stall the chat.
- Flooding: many machines at once can keep a listener busy. Before you have verified your peer, strangers can also keep prompting you to verify them.
- Probing: anyone who can reach the port can learn the listener's public key. A connecting side that finds a changed key has already shown its own.
- What stays on screen: terminal logs, screenshots, or the other person.
- A verified peer: they could pad a message so it wraps and looks like a line from the program. Real chat text always starts with their name.
- A future quantum computer impersonating you, if it gets your public key some other way, such as by connecting to you while you listen.

<details>
<summary><b>If you see the key warning</b></summary>

A saved name showed up with a different key, and the connection was closed. Ask that person, in person or by phone, whether they really have a new key. Only then run `encrypted-chat forget NAME` and verify again.

</details>

<details>
<summary><b>All commands and exit codes</b></summary>

| Command | What it does |
|---|---|
| `id` | show your fingerprint |
| `listen --peer NAME [--addr :7777]` | wait for NAME |
| `connect --peer NAME HOST:PORT` | connect to NAME |
| `forget NAME` | remove NAME's saved key |
| `version` | show the version |

Exit `0` ok, `1` error, `2` usage, `3` key changed or not accepted, `4` connection lost. A listener waits again instead of exiting with `4`.

</details>

<details>
<summary><b>Updating from an earlier version</b></summary>

v0.3.1 and v0.3.0 talk to each other. From v0.1 or v0.2, both people need to update: v0.3 does not talk to them. Your keys, saved peers and fingerprints stay the same.

</details>

<details>
<summary><b>How it works</b></summary>

- First the connecting side sends a version byte and a fresh ML-KEM-768 (FIPS 203) public key, and the listener replies with a ciphertext, using Go's `crypto/mlkem`.
- Then `Noise_XXpsk0_25519_ChaChaPoly_SHA256` from [flynn/noise](https://github.com/flynn/noise), with the ML-KEM secret as the pre-shared key and both ML-KEM messages in the prologue. No homemade cryptography.
- ML-KEM keys are new for every session and never saved. There is no option to turn this off and no fallback.
- A fingerprint is the first 128 bits of a SHA-256 hash of a long-term public key.
- Saved keys belong to the name you chose, not to an IP address.
- Messages are padded to steps of 256 bytes and limited to 4096 bytes. A line typed or pasted at a terminal is limited to 4094, because the terminal itself cuts longer lines. Too long is refused, never sent cut short.
- Control characters and text-direction overrides in received text are shown as `�`, so a message cannot drive your terminal.
- Keepalives every 15 seconds; a session silent for 45 seconds is dropped.
- A listener keeps listening when a stranger fails, is refused or sits idle. While you decide about one connection, others wait in a short line, at most two from any one address.
- On disk, in your config folder (or `$ENCRYPTED_CHAT_DIR`): your private key and the public keys you verified, readable only by you. A key file that is a link or open to others is refused, and a key is never overwritten.

</details>

<details>
<summary><b>Quantum computers</b></summary>

**Recorded chats are protected against future quantum computers as long as ML-KEM or X25519 holds.** Someone who records a chat today has to break both.

**A recording also hides both long-term public keys.** The ML-KEM secret is mixed in before anything is encrypted (`psk0`), so the same two locks cover the keys as cover the text. Without this, a future quantum computer could read the keys from a recording, work out the private keys and pose as you.

**It does not hide a listener's key from someone who connects to it.** Anyone who can reach the port can run the exchange with their own ML-KEM key and learn the listener's long-term public key.

**Proving who you are is not post-quantum.** It still uses X25519 only, so a large quantum computer that has your public key could pose as you.

</details>

<details>
<summary><b>Build and test</b></summary>

```
go test -race ./...
```

The tests cover replayed, reordered, reflected, altered, cut-off and oversized messages, altered handshakes, two-way key changes, two connections at once, strangers holding a listener, terminal escape codes and a silent peer. For the ML-KEM exchange they also cover a changed or swapped public key and ciphertext, wrong sizes, a cut-off or stalled exchange, older peers, a mismatched secret and an attacker who has a recording and has broken X25519. Further tests cover a replayed handshake, one address trying to crowd the line, reconnecting after a cut, long terminal lines, and fuzzed handshake and message input.

</details>

---

Use it only on systems and networks you own or are authorized to use.

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
