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
| 7. Relay (needs more than one link) | later |

Protocol notes for the Flipper: [docs/PROTOCOL.md](docs/PROTOCOL.md).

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
