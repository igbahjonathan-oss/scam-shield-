# ScamShield NG

ScamShield NG is a native Android network-security application project intended to provide local VPN-based filtering without an external VPN server or paid APIs.

## Milestone 1 status

This milestone establishes a Kotlin Android project, a basic status screen, user-controlled VPN-service lifecycle foundation, unit tests, and build documentation.

**Important:** Packet forwarding, DNS filtering, ad blocking, scam-domain blocking, tracker blocking, and malware detection are not implemented. The service does not establish a TUN interface. The ON/OFF control starts and stops the Android VPN service foundation after Android's VPN consent flow; it does not mean traffic is protected. This avoids creating a non-functional tunnel that could interrupt connectivity.

## Requirements

- Android Studio with Android SDK Platform 35
- JDK 17
- Gradle 8.9
- Android device or emulator running Android 8.0 (API 26) or later

## Open and build

1. Clone this repository and open its root folder in Android Studio.
2. Allow Gradle sync to complete and install Android SDK Platform 35 if prompted.
3. Build the debug APK:

   ```bash
   gradle :app:assembleDebug
   ```

4. Run JVM unit tests:

   ```bash
   gradle :app:testDebugUnitTest
   ```

The debug APK is generated at `app/build/outputs/apk/debug/app-debug.apk`.

## Architecture

- `MainActivity`: native Android status screen and ON/OFF service control.
- `core/ProtectionState.kt`: pure protection-state model that prevents a running service from being mistaken for active filtering.
- `vpn/ScamShieldVpnService.kt`: Android `VpnService` lifecycle and foreground notification foundation. No TUN interface or packet engine is created.
- `app/src/test`: JVM unit tests for protection-state behavior.
- The app reconciles the persisted VPN service flag with Android's live service state on resume and clears it on stop, revoke, and destroy.

## Privacy and networking

- No external VPN server is configured.
- No paid API or third-party network service is used.
- This milestone does not capture, inspect, redirect, or block network traffic.
- The app must not claim protection until a real packet-processing and filtering implementation is added and tested.

## Next milestone

Implement and test a real local packet-processing path, safe DNS handling, fail-safe behavior, configurable blocklists, and verification that allowed traffic continues to work while blocked domains are denied.
