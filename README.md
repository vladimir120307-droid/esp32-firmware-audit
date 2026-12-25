# ESP32 firmware audit

Reads the ESP32 firmware you ship and lists what an EN 18031 or Cyber Resilience Act assessment would stumble over: what it is, where in the file it is and how to fix it.

**[Try it in your browser](https://vladimir120307-droid.github.io/esp32-firmware-audit/)**. The firmware stays on your computer.

![Report about a careless build: 7 problems, 13 points to explain, a map of the flash](docs/report.png)

Source code and settings show what was meant. The binary shows what customers get: the private key that came with an example, the password in a log text, the ESP-IDF branch that has had no fixes since 2024. So this tool reads the binary.

## Why now

Radio equipment that goes online has had to meet the security requirements of the EU's Radio Equipment Directive since 1 August 2025, and EN 18031 is the usual way to show it. On 11 December 2027 the Cyber Resilience Act [takes over](https://eur-lex.europa.eu/eli/reg_del/2026/339/oj/eng). Its [duty to report](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting) exploited holes has applied since 11 September 2026. Both want evidence about the product you really sell.

## Use it

```sh
pipx install git+https://github.com/vladimir120307-droid/esp32-firmware-audit

esp32-audit build/                      # build folder of ESP-IDF or PlatformIO
esp32-audit firmware.bin                # one app image
esp32-audit flash.bin --html report.html --sbom sbom.cdx.json
```

It needs Python 3.10 and nothing else.

| Option | What it does |
| --- | --- |
| `--fuses fuses.json` | Adds what is burnt into the chip. Get the file with `espefuse.py summary --format json > fuses.json` |
| `--look-for mine.txt` | Looks for your own passwords, one `NAME=value` per line. Finds them as text, UTF-16, hexadecimal, base64 and backwards. Only their names are printed |
| `--html` `--json` `--sarif` `--sbom` | A page to print, data for scripts, findings for GitHub's code scanning, a parts list in CycloneDX 1.6 |
| `--fail-on explain` | Exit code 1 also for points that only need an explanation. `never` always gives 0 |

### In GitHub Actions

```yaml
- uses: vladimir120307-droid/esp32-firmware-audit@v1
  id: audit
  with:
    firmware: build
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: ${{ steps.audit.outputs.sarif }}
```

The job fails when there is a problem, and the report is in its summary.

## What it checks

| Topic | Questions | EN 18031-1 |
| --- | --- | --- |
| Updates | Is the firmware signed, and is the signature right? Does the chip insist on it? Are there two app slots? Does an update come over https? Does a broken one go back by itself? Can an old version come back? | SUM |
| ESP-IDF | Does its branch still get fixes, and for how long? Is it the latest version? Which published holes does it have, and is the part with the hole in your image? | GEC |
| Keys and passwords | Private keys, access keys of 13 kinds, logins in addresses, your own secrets | CCK |
| Storage | Is a Wi-Fi password readable in NVS? Are NVS, flash and crash dumps encrypted? | SSM |
| Connections | Expired and soon expiring certificates, http and mqtt without TLS, skipped server checks, 3DES and the like | SCM, CRY |
| Open doors | Setup Wi-Fi without a password, JTAG and serial download, debugger after a crash, a forgotten factory test, stack guard, passwords in the log, the name of whoever built it | ACM, GEC |

There are 29 checks. Each one also names its letter in Annex I of the Cyber Resilience Act. Every answer is one of four:

- **Problem**: fix it before an assessor sees the device.
- **Explain**: fix it, or write down why it is acceptable in your product.
- **Can't tell**: the file doesn't show it. The answer says where to look.
- **Fine**: the file shows that it is done.

## How it was checked

- The tests compare it with Espressif's own tools: signatures (RSA-3072 and ECDSA P-192, P-256, P-384) with espsecure, fuses with espefuse, stored settings with the NVS generator, segments and checksums with esptool. The parts list goes through the official CycloneDX schema.
- `samples/` has two real builds of a greenhouse sensor that doesn't exist. One makes the usual mistakes, the other has none of them. Names, keys and addresses in them are made up.
- The page in the browser runs the same code. A test opens it, gives it the samples and compares its answers with the command's.
- By hand it has read 13 published firmware images of four other projects without an error.

## What it doesn't do

- It is not an assessment and not a certificate. EN 18031 also asks about things that no image shows, such as logins, factory resets and your documents. The report lists them.
- It can't read encrypted images and won't help to decrypt one. Take the image from your build.
- A text in the image doesn't prove that it is used. An `http://` address may be a leftover of a library. And finding nothing proves nothing: `setInsecure()` in an Arduino sketch leaves no trace, so that check says "can't tell".
- It knows the holes that Espressif has published for ESP-IDF, up to the date in the report. For other libraries give the parts list to a scanner such as Grype or Dependency-Track.

## Work on it

```sh
pip install -e .[dev]
pytest
python page/build.py site               # the page for the browser
python tools/update_idf.py              # new versions and holes from Espressif, needs GITHUB_TOKEN
python samples/build.py                 # both sample images, needs PlatformIO
```

MIT licence. Not affiliated with Espressif.
