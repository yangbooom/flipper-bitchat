# bitchat for Flipper Zero

Chat over Bluetooth LE with people nearby who run [bitchat](https://github.com/permissionlesstech/bitchat), with no
internet and no phone network. The Flipper joins the bitchat mesh as a peer:

- reads and sends messages in the public chat (`#mesh`)
- has end-to-end encrypted private chats with each peer (Noise XX, the same as the bitchat apps)
- relays between two bitchat devices that cannot reach each other

**Demo (1:13)** · A Flipper Zero and a Mac exchanging messages over Bluetooth LE.

https://github.com/user-attachments/assets/a902799f-4a2d-4dc5-ba9f-d59909618431

[How I built it](https://youngbum.kim/en/posts/flipper-bitchat/) · [한국어](https://youngbum.kim/posts/flipper-bitchat/)

| | |
|:-:|:-:|
| ![public chat](docs/img/mesh.png) | ![private chat](docs/img/dm.png) |
| `#mesh`, the public chat | a private chat, `me:` once delivered |
| ![chat list](docs/img/chats.png) | ![keyboard](docs/img/keyboard.png) |
| hold OK: pick the chat | OK: write, the preset is the default text |

*Screenshots from the Flipper's own screen, over USB.*

## What you need

- **A Flipper Zero with an SD card.** The app keeps its identity and the clock offset in `/ext/apps_data/bitchat/`.
- **Custom firmware on the Flipper:** the patched Momentum build with ST's full BLE stack, from
  [flipper-ble-scanner](https://github.com/yangbooom/flipper-ble-scanner). The Flipper's stock radio stack is
  "light": it cannot scan or connect to other devices. The app does not load on stock firmware, official
  Momentum or Unleashed. Installing an official firmware update later removes the patch: flash it again after.
- **At least one other bitchat device nearby,** with the bitchat app open:
  - an iPhone with [bitchat](https://apps.apple.com/app/bitchat-mesh/id6748219622) in the foreground, or
  - a Mac with bitchat open.

  The iPhone is not required: a Mac alone is enough. But without another device the Flipper has no one to chat
  with, and on its first start it cannot send: it learns the time from another device.
  Android is not tested. A debug build of bitchat (built in Xcode) uses a different service ID and does not find
  the Flipper.
- **A computer with [qFlipper](https://flipperzero.one/update)** and a USB cable. The app is not in the Flipper app
  catalog, because it needs custom firmware.

## Install

Flashing replaces the Flipper's firmware and its radio stack. It is recoverable (qFlipper repair, or install official
Momentum again), but you do it at your own risk. Read
[Heads up](https://github.com/yangbooom/flipper-ble-scanner#heads-up) first, and back up the Flipper in qFlipper.

1. Download the firmware, `momentum-d3f89dfe-full-ble.tgz`, from the
   [firmware release](https://github.com/yangbooom/flipper-ble-scanner/releases/tag/momentum-d3f89dfe-full-ble).
2. In qFlipper, choose **Install from file** and pick the `.tgz`. Keep the Flipper on USB until it has restarted.
3. Download `bitchat.fap` from the [latest release](https://github.com/yangbooom/flipper-bitchat/releases/latest).
   In qFlipper's file manager, copy it to `SD Card/apps/Bluetooth/`.

If the updater stops at "Waiting for SD card" or "Manifest pointer error", hold Back to cancel and see
[the firmware repo's install notes](https://github.com/yangbooom/flipper-ble-scanner#install).

### Build it yourself

You need macOS or Linux, with `git`, `python3` and `dfu-util`, and about 2 GB of disk. Close qFlipper first: it takes
the Flipper's serial port.

1. Clone this repo and flipper-ble-scanner next to each other:
   ```sh
   git clone https://github.com/yangbooom/flipper-ble-scanner
   git clone https://github.com/yangbooom/flipper-bitchat
   ```
2. Build the firmware and flash it once, with the radio stack:
   ```sh
   cd flipper-ble-scanner
   ./build.sh            # fetches Momentum dev d3f89dfe, applies the patch, builds
   ./build.sh flash-fw   # installs the full radio stack and the firmware through the updater
   ```
3. Build and install the app. It starts on the Flipper and stays in Apps > Bluetooth > bitchat:
   ```sh
   cd ../flipper-bitchat
   ./build.sh launch
   ```

## Use

1. On the Flipper, open Apps > Bluetooth > bitchat.
2. Open bitchat on the iPhone or the Mac. Keep it in the foreground on the iPhone: in the background, iOS hides
   the bitchat service from other scanners.
3. Wait for `linked` at the top right (a few seconds). The Flipper shows up in the bitchat app's people list under
   the Flipper's name. On the first start, `clk?` shows until the first announce arrives.
4. Push OK to send the preset message to `#mesh`, or hold OK to pick a private chat.

### Controls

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
- Right: `linked` when a bitchat device has connected to the Flipper, else `adv` (waiting). `+1` when the Flipper has also connected to a second bitchat device. With two links, the Flipper relays between them. `clk?` on the first start, until the Flipper has learned the time: nothing can be sent before that.

What the chat shows:
- In `#mesh`: `nick: text` is a public message. `nick (unverified)` is a message whose signature does not match the key in the sender's announce, or whose sender has not announced; its text is not shown. `me: text` is one you sent.
- In `@nick`: `nick: text`, and `me. text` for one you sent. It changes to `me: text` when the other side confirms delivery.
- The chat list has every peer whose announce the Flipper verified, directly or relayed. A peer not in the list has not announced yet: wait for its next announce. Only these peers can open a private chat.
- If there was no session with that peer, the Flipper starts the handshake first. The message goes out when it completes, or `no answer, not sent` shows after 10 s.
- Errors show in every chat. Link changes show only in the title bar.

### Limits

- Only ASCII shows; other characters show as `?`.
- Public messages: 5 at once, then 1 every 10 s, and the same text at most twice in 10 minutes. These limits match iOS, which hides messages over its own spam limits.
- Private messages: at most 255 bytes. They are not stored, and sessions end when the app quits.

## Development

| Milestone | State |
|---|---|
| 1. Radar: find phones advertising the bitchat service | done |
| 2. Peripheral: advertise + GATT server, receive and decode frames from the phone | done |
| 3. Identity (X25519 + Ed25519 on SD) and UTC clock | done |
| 4. Announce: show up as a peer on the phone | done |
| 5. Send and receive public messages (fragments, inflate) | done |
| 6. Private chats (Noise XX, either side starts) | done |
| 7. Relay: a second link to another device, frames forwarded between the two | done |

Protocol notes for the Flipper: [docs/PROTOCOL.md](docs/PROTOCOL.md). Changes: [docs/changelog.md](docs/changelog.md).

```sh
./build.sh          # build app/bitchat.fap
./build.sh launch   # install to Apps > Bluetooth and start it
./tools/test.sh     # Linux (install libssl-dev on Ubuntu) or macOS (CommonCrypto)
python3 tools/noise_ref.py ../bitchat/bitchatTests/Noise/NoiseTestVectors.json   # independent python reference
```

### Device checks

On each of iOS, macOS and Android, record the OS and bitchat version. Check discovery,
public messages in both directions, and DMs
initiated by each device. Disconnect during setup, then reconnect and retry. Confirm
that only the acknowledged message changes to `me:` after scrolling through 80 rows.
With two connected devices, check relaying in both directions. Host tests do not
establish radio interoperability.

## License

GPL-3.0, same as flipper-ble-scanner and Momentum.
