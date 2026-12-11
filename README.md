# flipper-bitchat

[bitchat](https://github.com/permissionlesstech/bitchat) BLE mesh peer for Flipper Zero.

Needs the patched Momentum firmware with ST's full BLE stack from
[flipper-ble-scanner](https://github.com/yangbooom/flipper-ble-scanner): the stock light stack cannot scan or connect.

## Status

| Milestone | State |
|---|---|
| 1. Radar: find phones advertising the bitchat service | done |
| 2. Peripheral: advertise + GATT server, receive and decode frames from the phone | done |
| 3. Identity (X25519 + Ed25519 on SD) and UTC clock | done |
| 4. Announce: show up as a peer on the phone | done |
| 5. Send and receive public messages (fragments, inflate) | done |
| 6. Private chats (Noise XX, either side starts) | done |
| 7. Relay: a second link to another device, frames forwarded between the two | done |

Protocol notes for the Flipper: [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Controls

| Key | Chat screen |
|---|---|
| Up / Down | Scroll the history |
| Left / Right | Pick a preset message |
| OK | Write a public message, with the preset as the default text |
| Long OK | Pick a peer, then write a private message to it |
| Back | Quit |

On the keyboard:
- To send the preset as it is, push OK: the cursor starts on Enter.
- To type your own text, type over the preset. The keyboard has no space key: type `_` and it is sent as a space.
- Back returns to the chat without sending.

The title bar shows `linked` when a phone uses the Flipper's GATT server. It shows `+1` when the Flipper has also connected to a second bitchat device. With two links, the Flipper relays between them. The second link needs ST's full BLE stack.

What the chat shows:
- `nick: text`: a public message. `nick (unverified)`: a message whose signature does not match the key in the sender's announce, or whose sender has not announced; its text is not shown.
- `[DM] nick: text`: a private message to you. Only peers that announced themselves can open a private chat. `[DM] me > nick: text`: one you sent. `[DM] delivered` / `[DM] read`: acks from the other side.
- `relay link up` / `relay link down`: the second link.
- `DM: connecting to nick`: there was no session with that peer, so the Flipper started a handshake. The message goes out when the handshake completes, or `nick did not answer` shows after 10 s.

Limits:
- Only ASCII shows; other characters show as `?`.
- Public messages: 5 at once, then 1 every 10 s, and the same text at most twice in 10 minutes. These limits match iOS, which hides messages over its own spam limits.
- Private messages: at most 255 bytes. They are not stored, and sessions end when the app quits.

## Build

Expects `../flipper-ble-scanner` next to this repo, already built (`./build.sh` there).

```sh
./build.sh          # build app/bitchat.fap
./build.sh launch   # install to Apps > Bluetooth and start it
cc -I app tools/adv_test.c -o /tmp/adv_test && /tmp/adv_test   # host check of the adv parser
cc -I app -I tools app/proto.c app/lib/monocypher/*.c app/lib/uzlib/*.c tools/proto_test.c -o /tmp/proto_test && /tmp/proto_test   # wire format + crypto vs bitchat vectors
cc -I app -I tools app/noise.c app/lib/monocypher/monocypher.c tools/noise_test.c -o /tmp/noise_test && /tmp/noise_test   # noise xx vs cacophony
cc -I app -I tools app/dm.c app/noise.c app/proto.c app/lib/monocypher/*.c app/lib/uzlib/*.c tools/dm_test.c -o /tmp/dm_test && /tmp/dm_test   # private chat vs PROTOCOL.md 12.8
python3 tools/noise_ref.py ../bitchat/bitchatTests/Noise/NoiseTestVectors.json   # independent python reference
```

Open bitchat on the iPhone and keep it in the foreground: in the background iOS moves service UUIDs
into its overflow area, where a non-Apple scanner cannot see them.

## License

GPL-3.0, same as flipper-ble-scanner and Momentum.
