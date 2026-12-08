# Battery — RMP v0.6 Android transports

> Honest status: **nothing in this file was measured.** There is no
> Android SDK on the machine where this code was written, and no phone
> ran it. Every number below is either a value the code chooses (and
> says so) or a published Android behavior that must be verified in
> the field test. Do not quote any figure here as a measured result
> until the field test in the last section has been run.

## What each radio costs

### BLE advertising (`BleTransport`, advertiser)

- Settings chosen in code: `ADVERTISE_MODE_LOW_POWER`,
  `ADVERTISE_TX_POWER_MEDIUM`, connectable, no timeout.
- Advertising is the cheapest radio job here: the controller sends a
  short packet on three channels a few times per second and mostly
  sleeps. Low-power mode stretches the interval between packets
  (fewer packets, shorter range) precisely to trade range for battery.
- Cost driver: TX power. `MEDIUM` was chosen over `HIGH` because a
  mesh node advertises for hours; `HIGH` buys a few meters of range
  for measurably more drain. If field tests show peers are missed at
  20–30 m, raising TX power is the first knob — and its battery cost
  must be re-measured when it is turned.
- The scan response (beacon) costs nothing extra: it is only sent
  when a scanner asks for it.

### BLE scanning (`BleTransport`, duty-cycled scanner)

- This is the hungriest BLE job, and the only one with a duty cycle
  in code: **10 s on, 20 s off** (`SCAN_WINDOW_MS` /
  `SCAN_REST_MS`), i.e. the scanner runs ~33% of the time.
- Settings chosen in code: `SCAN_MODE_LOW_POWER`,
  `MATCH_NUM_ONE_ADVERTISEMENT` (one callback per peer per window,
  not one per packet), and a `ScanFilter` on the RMP service UUID.
- The filter matters for battery *and* correctness: on Android 8+ an
  **unfiltered scan pauses while the screen is off**; a filtered scan
  keeps delivering results. It also keeps the CPU asleep instead of
  waking it for every BLE device in the building.
- Android 7+ throttles scan start/stop cycles (more than 5 starts in
  30 s gets throttled). One start per 30 s cycle stays under that
  limit by construction — do not shorten the cycle without checking
  this limit first.
- Expected trade-off, not a measurement: a peer that appears during a
  20 s rest window is not seen until the next window, so worst-case
  discovery latency is ~30 s. That is the price of the duty cycle.

### GATT connections (`BleTransport`, client + server)

- Each connected peer holds a BLE link. The code caps simultaneous
  GATT client connections at **4** (`MAX_GATT_CONNECTIONS`): every
  extra link is another radio schedule to maintain.
- A connected link costs more than advertising + scanning, because
  the two phones exchange packets on a connection interval even when
  idle. If the field test shows the battery cost is dominated by
  links rather than scanning, the fix is to connect only long enough
  to exchange frames and then disconnect — that is a protocol-layer
  decision, not a transport change.

### Wi-Fi Direct (`WifiDirectTransport`)

- **Group owner (GO) is the expensive role.** The GO keeps its Wi-Fi
  radio awake as an access point, holds a `ServerSocket`, and relays
  every frame between clients. Expect the GO's drain to be several
  times a client's: Wi-Fi transmit power is far above BLE, and the
  radio cannot sleep while it is an AP. In a real deployment the GO
  should ideally be the phone with the most battery (or a plugged-in
  phone) — today the first phone to create the group wins, with no
  battery awareness. That is a known gap, not a bug: record it as
  future work.
- **Client** cost is lower but still well above BLE: the Wi-Fi radio
  must stay associated, and every frame is a TCP round trip to the GO
  (plus the GO's relay transmit).
- Discovery (`discoverPeers`) is bursty and cheap relative to holding
  a group, but it is retried with exponential backoff (2 s → 32 s,
  max 5 attempts) so a phone in an empty field does not scan forever.

### Routing and the battery trade-off

`TransportManager` routes frames ≤ 512 bytes to BLE first (cheap,
no group needed) and larger frames to Wi-Fi Direct only. The
consequence: a chatty protocol that sends many small frames stays
mostly on BLE, while any frame over 512 bytes wakes the Wi-Fi radio
path. If the protocol layer fragments aggressively, almost everything
stays on BLE — good for battery, bad for latency. That balance is a
protocol decision; the transport only reports which radio carried
each frame (the `transportName` tag in `onFrame`).

## Why a foreground service is mandatory

- A background service is killed minutes after the app leaves the
  foreground, and background BLE scans are paused/throttled by the
  system. Without a foreground service the mesh would silently stop
  relaying whenever the user locks the phone — the worst failure mode
  for an emergency messenger, because nothing would look broken.
- The foreground service (type `connectedDevice`, see
  `AndroidManifest.xml`) keeps the process alive and shows a
  permanent notification. The notification is the point: the user can
  see the mesh is running, and can stop it.
- Cost of the service itself: it does not drain battery directly —
  it only *permits* the radios to keep running. The drain comes from
  the radios above. Do not "optimize" by dropping the service; the
  radios would stop instead.

## What to measure in the field test

Run on two real phones (same model if possible, then mixed models),
with the app in the foreground service, screen off, for at least 2 h
per scenario. Record with Android Studio's Energy Profiler or
`adb shell dumpsys batterystats` (reset with
`adb shell dumpsys batterystats --reset` before each run).

| # | Scenario | What to record |
|---|----------|----------------|
| 1 | BLE only, no peers in range | %/h drain; confirms the duty cycle and advertising baseline |
| 2 | BLE only, 1 peer, idle (no frames) | %/h drain; cost of holding a GATT link vs. advertising only |
| 3 | BLE only, 1 peer, 1 small frame / 10 s | %/h drain; cost of real traffic on the cheap radio |
| 4 | Wi-Fi Direct, phone as client, idle | %/h drain |
| 5 | Wi-Fi Direct, phone as group owner, idle | %/h drain; expect clearly higher than #4 |
| 6 | Wi-Fi Direct, GO with 2 clients, 1 frame / 10 s | %/h drain; cost of relaying |
| 7 | Both radios, 2 peers, screen off, 2 h | %/h drain; the realistic mesh case |
| 8 | Both radios, screen off, overnight (8 h) | total %; the number users will actually ask about |

Also record, per scenario:

- Discovery latency: time from second phone starting to first frame
  received (BLE scan duty cycle makes this up to ~30 s by design).
- Missed frames: frames sent vs. frames received, per radio (the
  `transportName` tag in `onFrame` exists for this).
- Whether the foreground notification stayed up and the service
  survived the screen-off period (if it did not, the battery numbers
  are meaningless — the radios were not running).
- Phone model, Android version, and whether battery optimization was
  disabled for the app (some vendors kill even foreground services;
  record the vendor behavior, do not hide it).

Acceptance bar (suggested, to be confirmed by the field test, not
asserted here): idle BLE-only mesh under ~2 %/h, and an overnight
screen-off run that leaves the phone usable in the morning. If the
numbers are worse, the first knobs are: longer scan rest window,
lower BLE TX power, and disconnecting GATT links when idle — in that
order.
