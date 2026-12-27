# Warframe IRC

The Warframe in-game chat is based on IRC. For the most part it appears to be standard, and run a customised version of InspIRCd.

The following things are required to authenticate and chat on the Warframe IRC:

- Read `NOTICE` message sent on connect, get the auth code from it (`:Auth <code>:`)
- Compute token based on auth code, current unix timestamp, and nonce (see `irc_password.py`)
- Send `NICK` message with your in-game nick
- Send `USER` message with the following parameters: `USER <account id> 0 * <token>` (in 5.3.9.1 JS, `<account id>` has a platform suffix `_0` for PC / `_1` XB1 / `_2` PS4 / `_3` Switch / `_4` Apple, plus `X` for Cross-Save accounts, e.g. `<account id>_0X`)

The channel list can be downloaded from the servers. Most channel names use shorthands, for example "#Q_EN_EU" or "#G_EN_EU", where the first letter is a prefix denoting the type of chat, and the latter part the region and language.

Most prefixes are relatively easy to guess, "G" for "General", "T" for "Trading", "R" for "Recruiting", and "Q" for "Q&A". There are channels for specific zones and clans as well. The latter are prefixed with "C" followed by the Clan ID.

**Note:** If you have a rooted phone the IP and userid/nonce can be obtained from the Warframe Companion config file at `/data/data/com.digitalextremes.warframenexus/shared_prefs/titanium.xml` (see `playerInfo`).

**Note (5.3.9.1):** Native IRC support (`ircPassword` and socket functions) was removed from `libdeutil.so` in Warframe Companion 5.3.9.1, so the IRC password derivation algorithm could not be re-verified from the 5.3.9.1 APK (though `scripts/psk.bin` and the scripts have been updated to the new 727-byte PSK).

## HexChat plugin

See the `hexchat/` folder for details
