# iPod Transfer

A small Windows app that copies the music on an iPod touch to your PC, with proper file names, sorted into artist and album folders.

It only reads from the iPod. It has no code that can change or delete anything on it.

## Download

Get `iPod Transfer.exe` from the **Releases** section of this page. There is nothing to install.

The app isn't signed, so Windows may show a warning the first time. Choose **More info**, then **Run anyway**, or build it yourself with the steps below.

## Use

You need Windows and iTunes, which provides the USB connection to the iPod.

1. Open iTunes and leave it running.
2. Plug in the iPod, unlock it, and tap **Trust** if it asks.
3. Open iPod Transfer and click **Find my iPod**.
4. Pick your songs and click **Copy**.

> **If iTunes offers to erase or sync the iPod, choose Cancel.** Syncing with a different library can remove the music on it.

## Good to know

- Copy-protected songs (`.m4p`) are labelled and left unselected. Copies only play in iTunes under the account they came from. This app does not remove copy protection.
- Songs that were never downloaded to the iPod can't be copied.
- If a copy is interrupted, press **Copy** again. Songs that are already there are skipped.
- Older iPods that need TLS 1.0 or SSL 3.0 are supported. That old encryption is only used over the USB cable.
- Testing so far has mostly been against a simulated iPod, so reports from real devices are welcome. Include the text under **Technical details** if you hit an error.

## Build

Install [Go](https://go.dev/dl/) 1.27 or later, then run this in the project folder:

```
go build -trimpath -ldflags "-s -w -H windowsgui" -o "iPod Transfer.exe" .
```

There are no other dependencies.

## Code

| File | What it does |
| --- | --- |
| `main.go` | App window, local web server and copy jobs |
| `device.go` | USB connection, pairing and reading files |
| `legacy.go` | Older encryption for older iPods |
| `library.go` | Song list and tags |
| `sqlite.go` | Reads the iPod's music database |
| `copy.go` | File naming and copying |
| `ui/index.html` | The interface |
| `mock/` | Simulated iPod used for testing |

Not affiliated with Apple. iPod and iTunes are trademarks of Apple Inc.
