# LiquidDrive

A Telegram cloud-drive Android app with a liquid-glass theme. Your private
Telegram channel becomes your personal drive: folders, uploads, downloads,
search, starred, recent, trash, backups and file previews — with an iOS 26
style liquid-glass interface (floating glass-pill tab bar, frosted glass
cards, and glass animations on tap, scroll and slide).

Inspired by TeleDrive's feature set. All code here is written from scratch;
no TeleDrive source code is used.

## Features

- **Real Telegram login** — your own api_id / api_hash (from
  my.telegram.org), phone number, login code and 2FA password. Session
  persists, so you log in once.
- **Private channel as your drive** — files are stored as messages in a
  private Telegram channel ("LiquidDrive Storage"), created or found on
  first login. Nothing is stored on any third-party server.
- **My Drive** — grid and list views, create/rename/delete folders,
  upload with progress, download, rename, move, star, archive.
- **Recent, Starred, Search** — fuzzy search across file names.
- **Trash** — restore or delete forever.
- **Backups** — back up files into a `Backups/<name>` folder.
- **Previews** — image, video, audio, PDF and text/code previews.
- **Settings** — storage stats, 4-digit PIN app lock, upload-workers
  slider, rebuild index from channel, log out.
- **Liquid glass everywhere** — floating glass-pill bottom tab bar with a
  morphing active bubble, transparent / surface / tinted glass buttons,
  glass toggles, sliders and dialogs, on a vivid blue gradient with
  drifting soft blobs. Every tap plays a glass press animation; scrolling
  and sliding morph the glass.

## Install

Download `liquiddrive.apk` from this repo and install it on your phone
(allow "Install unknown apps" when asked). Requires Android 5.0+ and
internet.

## First run

1. Get an api_id and api_hash: open **my.telegram.org/apps** in a browser,
   log in with your phone number, open **API development tools**, create an
   app, and copy the api_id (number) and api_hash (32-character hex).
2. Open LiquidDrive, paste the api_id and api_hash, tap Continue.
3. Enter your phone number (`+8801XXXXXXXXX`), tap Send code, enter the
   5-digit code Telegram sends you, then your 2FA password if your account
   has one.
4. The app finds or creates the private channel **"LiquidDrive Storage"**
   and opens My Drive. Tap **+** to upload a file.

## Build from source

Requires JDK 17 and Android build-tools 34.0.0.

```sh
./build/build.sh
```

This compiles the offline APK builder core (`build/core/`), builds
`liquiddrive.apk` from `app/index.html`, and verifies it
(apksigner v1+v2, aapt2 badging, zipalign). The signing identity is
generated once and kept in `build/signer/` (never committed), so later
builds install as updates over earlier ones.

## Project layout

```
app/index.html            The whole app (single file, incl. the gramjs
                          Telegram client bundle)
build/BuildLiquidDrive.java  APK builder driver
build/build.sh            Build + verify script
build/core/               Offline APK builder core (AXML/ARSC/ZIP/v1+v2
                          signing, written from scratch)
build/template-assets/    WebView wrapper template (manifest, layout,
                          resources, classes.dex)
build/icons/              Liquid-glass launcher icon, all densities
liquiddrive.apk           Built APK (v1.0)
```

## Known limits (v1.0)

- Not yet tested on a real phone; the real Telegram login has not been
  tested end-to-end. If login fails, check that Android System WebView is
  updated and the internet is on.
- Download uses the system share sheet (the WebView template has no
  native download handler); previews work fully.
- Proxy settings (MTProxy / SOCKS5 / HTTP) and automatic whole-folder
  backup sync are marked "Coming soon" in the app.
- Large downloads buffer in RAM; starred/trashed/archived flags live
  mainly in the on-device index (rebuild merges them by message ID);
  PDF preview needs internet (pdf.js loads on demand).

## License

MIT — see `LICENSE`. You may change the license if you prefer another.
