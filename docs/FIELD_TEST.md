# RMP v0.6 — Field test script (2–3 phones)

> **Status: not run yet.** This script is written before the first
> build, so it can be followed exactly once the app compiles. Every
> step has a pass/fail bar written in advance — if a step fails, the
> failure is data, not a reason to edit the script on the spot.
> Record results in the table at the end (or in a GitHub issue).

## Before you start

- [ ] App built from `android/` (`./gradlew :app:assembleDebug`) and
      installed on 2–3 phones (API 26+, BLE + Wi-Fi Direct).
- [ ] All 6 `VERIFY IN ANDROID STUDIO` items resolved (see
      `android/BUILD.md`).
- [ ] Each phone: Bluetooth on, Wi-Fi on, location on (Wi-Fi Direct
      discovery needs it below API 33), all runtime permissions
      granted (the app asks on first start).
- [ ] Each phone: battery > 50%, screen timeout set long (or keep
      the app in the foreground for the short tests).
- [ ] A notebook (paper or phone) for the log: time, phones, distance,
      what was sent, what arrived, and what did not.

## Phones and names

Name the phones A, B, C. Give each a distinct name in the app if it
asks for one (the beacon name is display-only). Keep the same letters
through the whole test.

## Test 1 — Discovery (BLE, same room)

1. Start the mesh on A and B, 2 m apart, both screens on.
2. Wait 60 s (beacons go out every ~30 s).
3. **Pass:** A lists B as a neighbor and B lists A (name + short id).
4. **Fail if:** either list is empty after 90 s, or a neighbor
   appears and disappears without moving.

## Test 2 — Text, one hop (BLE)

1. A sends "hello B" to B (unicast, from the destination spinner).
2. **Pass:** B shows the text in its inbox within 10 s, marked as
   received from A. Check it arrived **encrypted**: the sender's
   screen cannot tell you that — the proof is in the protocol
   (beacon key exchange), so also confirm in the log that B had
   discovered A *before* the message was sent.
3. Repeat B → A.

## Test 3 — SOS broadcast

1. A taps SOS.
2. **Pass:** B (and C, if present) show the SOS within 10 s.

## Test 4 — Multi-hop (A — B — C)

1. Place the phones in a line, A–B 20 m, B–C 20 m, A–C 40 m
   (out of BLE range: BLE is ~30 m, so A cannot reach C directly).
2. A sends a text to C.
3. **Pass:** C receives it (via B relaying). Confirm A did *not*
   list C as a neighbor — if A lists C, the phones were too close
   and the test proves nothing; move them apart and repeat.
4. Note the time from send to delivery.

## Test 5 — Long text over BLE (fragmentation + ACK)

1. A sends a 500-character text to B (type it, or paste it).
2. **Pass:** B receives the full text, complete (compare the first
   and last 20 characters with what A sent). Note how many seconds
   it took.
3. Repeat 5 times; count how many arrive complete.

## Test 6 — Screen off (foreground service)

1. With A and B connected, lock both screens (power button).
2. Wait 2 minutes, then A sends a text to B (wake A only).
3. **Pass:** B receives it with its screen still locked (check B
   after unlocking). This is the central v0.6 claim: the mesh must
   keep working with the screen off.
4. **Fail if:** nothing arrives until B is unlocked — that means the
   foreground service is not keeping the radios alive.

## Test 7 — Wi-Fi Direct (100 m)

1. Move A and B ~80 m apart (open space, line of sight if possible),
   out of BLE range.
2. Wait 60 s for Wi-Fi Direct discovery and group formation.
3. A sends a text to B.
4. **Pass:** B receives it. Note whether the app reports the
   Wi-Fi Direct transport (status line) and who became group owner.
5. Repeat with the phones swapped (B starts the group this time)
   if the first attempt fails.

## Test 8 — Battery (overnight, optional)

1. Fully charge A and B, start the mesh, lock the screens, leave
   them 8 h overnight in the same room.
2. In the morning: battery % on each phone, neighbors still listed,
   one text each way.
3. Record `adb shell dumpsys batterystats` if you have adb access.
   See `android/app/Battery.md` for the 8-scenario table.

## What to record for every failure

- Which test, which phones, distance, screen on/off, time.
- What the status line said (node id, neighbor count).
- Whether the *other* transport worked (e.g. BLE failed but
  Wi-Fi Direct delivered) — that narrows the bug to one radio.
- Whether restarting the app fixed it (state bug) or not (radio bug).

## Results log

| Date | Test | Phones | Distance | Result | Notes |
|---|---|---|---|---|---|
| | 1 discovery | | | | |
| | 2 text 1-hop | | | | |
| | 3 SOS | | | | |
| | 4 multi-hop | | | | |
| | 5 long text | | | | |
| | 6 screen off | | | | |
| | 7 Wi-Fi Direct | | | | |
| | 8 battery | | | | |
