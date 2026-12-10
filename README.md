# flipper-bitchat

[bitchat](https://github.com/permissionlesstech/bitchat) BLE mesh peer for Flipper Zero.

Needs the patched Momentum firmware with ST's full BLE stack from
[flipper-ble-scanner](https://github.com/yangbooom/flipper-ble-scanner): the stock light stack cannot scan or connect.

## Status

| Milestone | State |
|---|---|
| 1. Radar: find phones advertising the bitchat service | done |
| 2. Receive and decode public messages | |
| 3. Announce: show up as a peer on the phone | |
| 4. Send public messages | |
| 5. Relay | |
| 6. Private chats (Noise) | |

Protocol notes for the Flipper: [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Build

Expects `../flipper-ble-scanner` next to this repo, already built (`./build.sh` there).

```sh
./build.sh          # build app/bitchat.fap
./build.sh launch   # install to Apps > Bluetooth and start it
cc -I app tools/adv_test.c -o /tmp/adv_test && /tmp/adv_test   # host check of the adv parser
```

Open bitchat on the iPhone and keep it in the foreground: in the background iOS moves service UUIDs
into its overflow area, where a non-Apple scanner cannot see them.

## License

GPL-3.0, same as flipper-ble-scanner and Momentum.
