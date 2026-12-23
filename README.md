# encrypted-chat

A private chat between two people, in two terminals, on the same network.
No accounts, no server, no telemetry, and no chat history written to disk.

> **This has not been professionally audited.** It is a small learning project.
> Do not rely on it where a mistake could hurt someone.

## Install

Linux amd64. Download the binary and `SHA256SUMS` from the
[release](https://github.com/zxndmxn/encrypted-chat/releases/tag/v0.1.0), then:

```bash
sha256sum -c SHA256SUMS
install -m 755 encrypted-chat-linux-amd64 ~/.local/bin/encrypted-chat
```

Or from a checkout: `go build`.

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

- Handshake: `Noise_XX_25519_ChaChaPoly_SHA256` from
  [flynn/noise](https://github.com/flynn/noise). No homemade handshake.
- A fingerprint is the first 128 bits of a SHA-256 hash of a long-term public key.
- Saved keys belong to the name you chose, not to an IP address.
- Messages are padded to steps of 256 bytes and limited to 4096 bytes.
- Keepalives every 15 seconds; a session silent for 45 seconds is dropped.
- A listener keeps listening when a stranger fails, is refused or sits idle.
- On disk, in your config folder (or `$ENCRYPTED_CHAT_DIR`): your private key
  and the public keys you verified, readable only by you. A key file that is a
  link or open to others is refused, and a key is never overwritten.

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
- Future quantum computers.

Use it only on systems and networks you own or are authorized to use.

## Test

```bash
go test -race ./...
```

The tests cover replayed, reordered, reflected, altered, cut-off and oversized
messages, altered handshakes, two-way key changes, two connections at once,
strangers holding a listener, terminal escape codes and a silent peer.
