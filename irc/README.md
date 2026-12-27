# Warframe IRC

The Warframe in-game chat is based on IRC. For the most part it appears to be standard, and run a customised version of InspIRCd.

The following things are required to authenticate and chat on the Warframe IRC:

- Read `NOTICE` message sent on connect, get the auth code from it (`:Auth <code>:`)
- Compute token based on auth code, current unix timestamp, and nonce (see `irc_password.py`)
- Send `NICK` message with your in-game nick
- Send `USER` message with the following parameters: `USER <account id> 0 * <token>` (`<account id>` requires a platform suffix: `_0` PC, `_1` XB1, `_2` PS4, `_3` Switch, `_4` iOS, `_5` Android, plus `X` for non-PC accounts redirected to the PC cross-save servers, e.g. `<account id>_2X` for PS4 Cross-Save; native PC accounts use `<account id>_0` without `X`)

The channel list can be downloaded from the servers. Most channel names use shorthands, for example "#Q_EN_EU" or "#G_EN_EU", where the first letter is a prefix denoting the type of chat, and the latter part the region and language.

Most prefixes are relatively easy to guess, "G" for "General", "T" for "Trading", "R" for "Recruiting", and "Q" for "Q&A". There are channels for specific zones and clans as well. The latter are prefixed with "C" followed by the Clan ID.

**Note:** If you have a rooted phone the IP and userid/nonce can be obtained from the Warframe Companion config file at `/data/data/com.digitalextremes.warframenexus/shared_prefs/titanium.xml` (see `playerInfo`).

**Note:** Verified against the Warframe Android base game (`2026.11.27.12.32`, `libApp.so`) — the IRC authentication handshake and 17-round MD5 password derivation algorithm are unchanged, using the same 727-byte PSK (`scripts/psk.bin`) as Warframe Companion 5.3.9.1.

## HexChat plugin

See the `hexchat/` folder for details
