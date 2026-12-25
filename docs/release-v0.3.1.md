# v0.3.1

Fixes found by testing between two machines and by attacking the listener.

- A line too long for the terminal is now refused. Before, the terminal cut it
  and the shortened message was sent without any warning.
- Joined emoji and Persian text now arrive intact.
- A listener now waits again when a chat is cut, and takes the same person back
  without asking. Any other key is refused. A goodbye still ends it.
- While you are deciding whether to accept someone, one machine can no longer
  push others out of the line or fill the screen with notices.
- You are no longer asked to verify someone who has already left.

v0.3.1 works with v0.3.0: the handshake and saved keys are unchanged.
Not professionally audited.
