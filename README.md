# AppTunnel

모든 iOS 17+ 앱에 주입할 수 있는 **사이드로드 전용 범용 WireGuard / 프록시 터널 트윅** (`AppTunnel.dylib`)입니다.  
탈옥 프레임워크(`CydiaSubstrate`, `MobileSubstrate`, `ElleKit` 등)에 전혀 의존하지 않으며, 순수 Objective-C 런타임과 iOS 17+ `Network.framework` 프록시 API, 그리고 사용자 공간 WireGuard(`wireguard-go` + `gVisor netstack`) 엔진으로 처음부터 새로 작성되었습니다.

## 주요 특징

- **순수 사이드로드 전용 (`@rpath/AppTunnel.dylib`)**: 탈옥 없이 복호화된 IPA에 주입해 Sideloadly, ESign, Feather, SideStore, AltStore, LiveContainer, TrollStore 등에서 바로 사용할 수 있습니다.
- **내장 WireGuard 엔진 + 외부 프록시 지원**:
  - `.conf` 프로필을 앱 내부 사용자 공간에서 직접 구동하고, 로컬 인증 프록시(SOCKS5 / HTTP CONNECT)로 앱 트래픽을 라우팅합니다.
  - 외부 SOCKS5 / HTTP / HTTPS 프록시 서버 직접 연결도 지원합니다.
- **범용 호환성 설계**:
  - `NSURLSessionConfiguration` / `NSURLSession` 스위즐링과 `WKWebView` / `WKWebsiteDataStore` 동적 후킹(`WebKit` 강제 링크 없음)을 함께 지원해 인앱 웹뷰/OAuth 로그인까지 터널링합니다. WebKit 네트워크 프로세스는 프록시 인증 정보를 보내지 않으므로 WireGuard 모드에서는 웹뷰 전용 로컬 리스너를 사용합니다.
  - **누수 방지**(기본 켬): 웹뷰 WebRTC를 차단해(UDP STUN으로 실제 IP가 드러나는 경로) 실제 IP 노출을 막고, 시스템 미디어 프로세스가 직접 받는 AVPlayer 스트림(HLS 재생목록·세그먼트·키 포함)은 로컬 미디어 프록시를 거쳐 터널로 보냅니다(WireGuard 모드). NSStream/CFStream 소켓 스트림에는 SOCKS5 프록시를 설정합니다.
  - **확장 라우팅**(기본 켬, WireGuard 모드): Cronet/Chromium 등 자체 네트워크 엔진이 여는 BSD 소켓(`connect`)을 앱 자체 바이너리 범위에서만 재바인딩해 터널로 보내고, QUIC(UDP/443)은 막아 TCP로 강제합니다. `NWConnection`은 Network.framework 기본 privacy context 프록시로 처리합니다. 시스템 라이브러리와 AppTunnel 자신은 건드리지 않습니다.
  - **터널 DNS 리졸버**: 터널 안의 DNS 서버로 직접 질의하며, TTL 기반 캐시(긍정 30초~10분, NXDOMAIN 최대 2분), 동일 이름 동시 질의 병합, 0.7초부터 시작하는 빠른 재전송과 서버 교대, 잘린 응답의 TCP 폴백, A 응답 직후 AAAA 대기 중단을 지원합니다. 여러 주소가 나오면 1.5초 간격으로 엇갈려 연결을 시도합니다.
  - **자동 복구 워치독**: 죽은 로컬 리스너를 다시 열고, 연결 시도에 WireGuard 응답이 10초간 전혀 없거나 세션이 만료된 채 송신만 계속되면 UDP 소켓을 자동으로 재바인딩합니다.
  - `localhost`, `.local`, `127.0.0.1`, `::1`, `home.arpa` 등 LAN/로컬 도메인을 자동 우회해 AirPlay, Chromecast, 로컬 OAuth 콜백과 충돌하지 않습니다.
  - **엄격 차단 모드(Fail-Closed)**와 **호환성 모드(Best-Effort)**를 설정에서 전환할 수 있습니다.
  - `.appex` 확장 프로세스는 자동 건너뛰며, 시스템 데몬(패스키, Apple Pay, StoreKit, CloudKit, APNs, 외부 앱 실행 `openURL:`)에 간섭하지 않습니다.
- **보안 저장소**: WireGuard `.conf` 원문과 프록시 인증 정보는 `NSUserDefaults`가 아닌 iOS Keychain(`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`)에 암호화 저장되며, 각 앱의 번들 ID 기준으로 격리됩니다.
- **범용 인앱 설정 UI**:
  - **볼륨 업 → 다운 → 업 → 다운**: 어떤 앱 화면에서든 볼륨 버튼을 순서대로 눌러 설정 대시보드를 즉시 호출할 수 있습니다.
  - **플로팅 상태 버튼 (선택)**: 화면 가장자리에 자동 흡착되는 드래그형 상태 칩을 켜고 끌 수 있습니다.
  - 파일 앱에서 `.conf` 가져오기, 클립보드 붙여넣기, 터널 DNS/외부 IP 실시간 진단 모달을 제공합니다.

## 설치 및 주입 방법

1. GitHub Actions(`Build AppTunnel`) 아티팩트에서 `AppTunnel.dylib`을 다운로드합니다.
2. 복호화된 대상 앱 `.ipa`에 아래 도구 중 하나로 `AppTunnel.dylib`을 주입하고 서명합니다.
   - **Sideloadly**: `Advanced Options` → `Inject dylibs/frameworks`에 `AppTunnel.dylib` 추가
   - **ESign / Feather**: 앱 서명 화면의 `라이브러리(Dylib) 추가`에서 `AppTunnel.dylib` 선택
   - **LiveContainer**: 대상 앱의 `Tweaks` 폴더에 `AppTunnel.dylib` 복사
3. 앱을 실행한 뒤 기기의 **볼륨 업 → 다운 → 업 → 다운** 버튼을 순서대로 눌러 AppTunnel 설정을 엽니다.
4. WireGuard `.conf` 파일을 불러오거나 외부 프록시 정보를 입력하고 **터널 활성화**를 켠 뒤 앱을 완전히 종료했다가 다시 실행합니다.

## 프로젝트 구조

```text
AppTunnel/
├── engine/                     # Go 사용자 공간 WireGuard + 인증 프록시 엔진
│   ├── config.go               # WireGuard .conf 파서/검증기 및 UAPI 생성기
│   ├── socks5.go               # RFC 1928/1929 인증 SOCKS5 핸들러
│   ├── httpconnect.go          # HTTP/1.1 Basic 인증 CONNECT 핸들러
│   ├── tunnel.go               # wireguard-go + gVisor netstack 터널 코어
│   ├── redirect.go / aux.go    # 투명 소켓 리다이렉트 · WebKit 전용 리스너
│   ├── media.go                # AVPlayer용 로컬 미디어 프록시 (HLS 재작성)
│   ├── resolver.go / dialer.go # 캐시·재전송 DNS 리졸버, 다중 주소 엇갈림 연결
│   ├── capi.go                 # C ABI 브리지 (c-archive)
│   ├── tunnel_test.go          # 엔진 단위 테스트
│   └── build-engine.sh         # iOS arm64 정적 라이브러리 빌드 스크립트
├── src/                        # Objective-C++ 런타임 후킹 및 한국어 설정 UI
│   ├── ATNEngineBridge.h       # Go C ABI 헤더
│   ├── ATNCore.h / .mm         # 런타임 스위즐링, Keychain, 네트워크 경로 감시
│   ├── ATNSocketHooks.h/.mm    # 앱 이미지 한정 connect/sendto 심볼 재바인딩
│   ├── ATNSocketPolicy.h/.c    # 소켓 리다이렉트·UDP 차단 정책 (tests/에서 호스트 테스트)
│   ├── ATNTriggerManager.h/.mm # 3손가락 제스처 및 플로팅 버튼 관리
│   └── ATNSettingsViewController.h/.mm  # 설정 대시보드 및 진단 UI
├── Makefile                    # 순수 Theos library.mk 빌드 설정
└── .github/workflows/build.yml # Ubuntu 24.04 크로스 빌드 및 검증 CI
```

## 요구 사항

- iOS 17.0 이상 (`arm64`)
- 사이드로드 환경 (탈옥 불필요)

## 라이선스

MIT License
