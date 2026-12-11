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

The screen shows one chat at a time: `#mesh` (the public chat) or `@nick` (a private chat with that peer).

| Key | Chat screen |
|---|---|
| Up / Down | Scroll the chat |
| Left / Right | Pick a preset message |
| OK | Write to the chat on screen, with the preset as the default text |
| Long OK | Pick the chat: `#mesh`, or `@nick` for each peer in the mesh. Pick one to start a private chat with it |
| Back | Quit |

On the keyboard:
- To send the preset as it is, push OK: the cursor starts on Enter.
- To type your own text, type over the preset. The keyboard has no space key: type `_` and it is sent as a space.
- The keyboard title shows where the message goes. The recipient is fixed when the keyboard opens.
- Back returns to the chat without sending.

The title bar:
- Left: the chat on screen. ` *` follows it when another chat has new lines. In the chat list, those chats start with `* `.
- Right: `linked` when a phone uses the Flipper's GATT server, else `adv`. `+1` when the Flipper has also connected to a second bitchat device. With two links, the Flipper relays between them. The second link needs ST's full BLE stack. `clk?` until the clock is known: nothing can be sent before that.

What the chat shows:
- In `#mesh`: `nick: text` is a public message. `nick (unverified)` is a message whose signature does not match the key in the sender's announce, or whose sender has not announced; its text is not shown. `me: text` is one you sent.
- In `@nick`: `nick: text`, and `me. text` for one you sent. It changes to `me: text` when the other side confirms delivery.
- The chat list has every peer whose announce the Flipper verified, directly or relayed. A peer not in the list has not announced yet: wait for its next announce. Only these peers can open a private chat.
- If there was no session with that peer, the Flipper starts the handshake first. The message goes out when it completes, or `no answer, not sent` shows after 10 s.
- Errors show in every chat. Link changes show only in the title bar.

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
