# AppTunnel

**특정 앱 하나의 트래픽만 WireGuard 또는 프록시로 보내는 사이드로드용 iOS 트윅**입니다.

`AppTunnel.dylib`을 복호화된 IPA에 주입하면, 시스템 VPN을 켜지 않아도 그 앱 안에서 WireGuard 터널(사용자 공간 `wireguard-go` + gVisor netstack)이나 외부 SOCKS5 / HTTP / HTTPS 프록시가 동작합니다. 기기의 다른 앱과 시스템 트래픽은 그대로 두고, 주입한 앱만 다른 지역이나 다른 네트워크를 거치게 할 때 씁니다.

- 탈옥이 필요 없습니다. CydiaSubstrate, ElleKit 같은 후킹 프레임워크에도 의존하지 않습니다.
- 앱마다 설정이 따로 저장됩니다. 같은 dylib을 여러 앱에 넣어도 서로 다른 프로필을 쓸 수 있습니다.
- 설정은 앱 안에서 **볼륨 업 → 다운 → 업 → 다운**을 누르면 열립니다.

---

## 요구 사항

| 항목 | 내용 |
| --- | --- |
| iOS | 17.0 이상, `arm64` 기기 (iOS 17 미만에서는 자동으로 꺼짐) |
| 대상 앱 | 복호화된 `.ipa` |
| 주입 도구 | Sideloadly, ESign, Feather, LiveContainer, TrollStore 등 dylib 주입을 지원하는 도구 |
| 서버 | WireGuard `.conf` 프로필, 또는 SOCKS5 / HTTP / HTTPS 프록시 서버 |

## 설치

### 1. 파일 받기

GitHub의 Releases(배포된 경우) 또는 Actions의 `Build AppTunnel` 실행 결과에서 받습니다.

| 파일 | 용도 |
| --- | --- |
| `AppTunnel.dylib` | IPA에 주입하는 본체 |
| `com.hooray804.apptunnel_<버전>_iphoneos-arm64.deb` | rootless 탈옥 환경 또는 Feather 권장 패키지. UIKit을 쓰는 모든 앱에 로드되며, 앱마다 직접 켜기 전까지는 볼륨 단축 입력만 기다리고 네트워크에는 손대지 않습니다 |
| `THIRD_PARTY_NOTICES.txt` | 포함된 오픈소스 구성 요소의 라이선스 고지 |

### 2. IPA에 주입하고 서명하기

- Sideloadly: 복호화된 `.ipa` 로드 → `Advanced Options` → `Tweak Injection`에서 `Inject dylibs/frameworks` 체크 → `+ dylib/deb/bundle`로 `AppTunnel.dylib` 또는 `.deb` 추가 후 설치(또는 `Signing Mode`에서 `Export IPA`로 내보내기)
- ESign: `Files` 탭(`...` → `Import`)으로 `.ipa`와 `AppTunnel.dylib`(또는 `.deb`) 가져오기 → `.ipa` 선택 후 `Import App Library` → `Apps` 탭에서 앱 선택 → `Signature` → `More Settings` → `Add Library`(기본 `Frameworks/` 유지)에서 트윅 파일 선택 후 서명·설치
- **Feather**: `Library` 탭에서 `.ipa` 가져오기 → 대상 앱 선택 → `Sign(서명)` → `Advanced(고급)` → `Modify(수정)` → `Tweaks(트윅)` → `+`에서 `com.hooray804.apptunnel_<버전>_iphoneos-arm64.deb` 선택 후 `Start Signing(서명 시작)`
- **LiveContainer** (`.dylib` 전용):
  - **특정 앱에만 적용 (권장)**: `트윅(Tweaks)` 탭 → 오른쪽 위 `+` → `새 폴더(New folder)`로 폴더 생성(예: `AppTunnel`) → 폴더 안에서 `+` → `트윅 가져오기(Import Tweak)`로 `AppTunnel.dylib` 추가 → `앱(Apps)` 탭에서 대상 앱 길게 누르기 → `설정(Settings)` → `데이터(Data)`의 `트윅 폴더(Tweak Folder)`에서 생성한 폴더 선택 후 실행 (공유 앱으로 전환하기 전에 먼저 지정해야 함)
  - 모든 앱에 전역 적용: `트윅(Tweaks)` 탭 최상위(글로벌 폴더)에서 `+` → `트윅 가져오기(Import Tweak)`로 `AppTunnel.dylib` 추가 (AppTunnel은 앱별 기본값이 꺼짐이므로 원하는 앱에서만 켜서 사용 가능)
- GitHub Actions (`Inject IPA`): 저장소 포크 후 Actions 탭에서 `Inject IPA`를 실행하고 복호화된 IPA의 직접 다운로드 링크(`ipa_url`)를 넣으면 패치된 IPA가 만들어집니다. 공개 저장소의 실행 결과물은 GitHub에 로그인한 다른 사람도 내려받을 수 있으니 비공개 저장소에서 실행하세요. IPA 파일을 저장소에 커밋하지 마세요.

설치 이름이 `@rpath/AppTunnel.dylib`이므로 도구가 `Frameworks` 폴더에 넣고 로드 명령을 추가하면 됩니다.

### 3. 처음 설정하기

1. 앱을 실행하고 **볼륨 업 → 다운 → 업 → 다운**을 차례로 누릅니다(각 입력 사이 1초 정도 이내).
2. 방식을 고릅니다.
   - **WireGuard**: `.conf 파일에서 가져오기` 또는 `클립보드에서 붙여넣기`로 프로필을 넣습니다. 가져오면 자동으로 켜집니다.
   - **HTTP / HTTPS / SOCKS5**: 서버 주소, 포트, (필요하면) 사용자 이름과 비밀번호를 입력하고 `프록시 설정 저장`을 누릅니다.
3. `앱 전용 VPN · 프록시 사용`을 켭니다.
4. 상단 배너의 `앱 종료`를 누르고 앱을 다시 실행합니다. 네트워크 설정은 **다음 실행부터** 적용됩니다.
5. `출구 IP · 국가 확인`으로 터널을 거치는지 확인합니다.

## WireGuard 프로필

표준 WireGuard `.conf` 형식을 그대로 씁니다(UTF-8 또는 BOM이 있는 UTF-16, 최대 64KB).

```ini
[Interface]
PrivateKey = <클라이언트 개인 키>
Address = 10.0.0.2/32, fd00::2/128
DNS = 1.1.1.1
MTU = 1280

[Peer]
PublicKey = <서버 공개 키>
PresharedKey = <선택>
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

| 키 | 지원 | 비고 |
| --- | --- | --- |
| `PrivateKey`, `Address`, `PublicKey`, `Endpoint` | 필수 | `Endpoint`는 IP 또는 호스트 이름 |
| `DNS` | 선택 | 없으면 `1.1.1.1`. 이 서버로 **터널 안에서** 이름을 조회합니다 |
| `MTU` | 선택 | 1280~65535, 기본 1280. 1500보다 크면 1500으로 낮춰 씁니다 |
| `PresharedKey`, `PersistentKeepalive` | 선택 | |
| `AllowedIPs` | 선택 | 기본 경로(`0.0.0.0/0` 또는 `::/0`)를 포함해야 합니다. 앱 전체를 보내는 방식이라 분할 경로는 지원하지 않습니다 |
| `PreUp`, `PostUp`, `PreDown`, `PostDown` | 거부 | 셸 명령은 실행하지 않습니다 |
| `[Peer]` 여러 개 | 거부 | 피어는 하나만 지원합니다 |

`.conf` 원문과 프록시 비밀번호는 iOS 키체인(`AfterFirstUnlockThisDeviceOnly`)에 저장되며, 백업이나 다른 기기로 옮겨지지 않습니다.

## 프로필

설정의 **프로필** 섹션에서 WireGuard 또는 프록시 설정을 이름 붙여 저장해 두고, 앱마다 어떤 것을 쓸지 고를 수 있습니다.

- **이 앱의 연결 설정**: 프로필 없이 이 앱에 저장된 설정을 씁니다. 1.0.0과 같은 방식이며 기존 설정은 그대로 이어집니다(옮기거나 바꾸는 과정이 없습니다).
- **프로필을 고르면** 아래 WireGuard/프록시 설정 화면이 그 프로필을 보여 주고, 거기서 바꾼 내용은 프로필에 저장됩니다. 같은 프로필을 고른 다른 앱에도 함께 적용됩니다.
- **새 프로필 만들기**: 빈 프로필, 또는 지금 쓰는 설정을 복제해서 만듭니다. 만들기만 해서는 이 앱의 연결이 바뀌지 않고, 눌러서 골라야 적용됩니다.
- 이름 변경·삭제는 프로필을 왼쪽으로 밀어서 합니다. 다른 앱이 쓰던 프로필을 지우면 그 앱은 다음 실행부터 연결을 차단하고(다른 설정으로 몰래 바꾸지 않음) 설정 화면에서 다른 항목을 고르라고 알려 줍니다.
- 어떤 항목을 쓸지(선택)는 항상 앱마다 따로 저장되고, 앱을 다시 실행하면 적용됩니다.

**키체인 공유에 대해**: iOS 키체인은 앱의 서명에 따라 공유 범위가 정해집니다. 사이드로드 도구가 같은 인증서로 서명하면서 키체인 그룹을 넓게 잡거나(`TEAMID.*`), LiveContainer 안에서 실행하면 여러 앱이 같은 키체인을 봅니다. 이 경우

- 프로필 목록은 그 앱들이 함께 씁니다(어느 앱에서 만들어도 다른 앱에서 고를 수 있음).
- **이 앱의 연결 설정**의 `.conf`와 프록시 비밀번호도 그 앱들이 함께 씁니다. 서버 주소·포트·사용자 이름·모드는 앱마다 따로입니다. 앱마다 다른 서버를 쓰려면 프로필을 고르세요.

공유되는 앱은 WireGuard 개인 키와 프록시 비밀번호를 읽을 수 있고 프로필의 서버 주소를 바꿀 수도 있습니다. 같은 인증서나 같은 LiveContainer를 신뢰하지 않는 앱과 함께 쓰지 마세요.

현재 앱이 어느 쪽인지는 프로필 섹션 아래 설명과 진단 리포트의 `keychain app-only / shared`에 나옵니다.

## 연결 기록 (디버그)

`연결 확인 및 진단` → `연결 기록 (디버그)`를 켜고 앱을 다시 실행하면, 그 실행 동안 앱이 접속한 주소를 `연결 기록 보기`에서 볼 수 있습니다(최신순, 복사 가능).

| 표시 | 내용 |
| --- | --- |
| `URL` | 앱이 `NSURLSession`으로 보낸 요청의 메서드와 **전체 주소**(경로·쿼리 포함). 외부 프록시 모드에서도 기록됩니다 |
| `앱` / `웹뷰` / `소켓` | 엔진이 중계한 TCP 연결([LAN 예외](#lan-예외)로 직접 연결한 것 포함): 목적지 호스트·포트, TLS 서버 이름(SNI), 연결 시간, 지속 시간, 주고받은 바이트, 실패 원인. 일반 HTTP는 첫 요청의 주소도 보입니다 |
| `미디어` | 미디어 터널링을 거친 영상·음악 요청의 전체 주소와 HTTP 상태 |

- HTTPS는 종단 간 암호화라서 터널을 지나는 연결에서는 **도메인까지만** 보입니다. 경로까지 보이는 것은 `URL` 줄(앱 안에서 기록)과 일반 HTTP, 미디어뿐입니다. 웹뷰 안의 페이지 주소는 WebKit이 별도 프로세스에서 처리해서 도메인만 나옵니다.
- ECH(Encrypted Client Hello)를 쓰는 사이트는 SNI 자리에 실제 도메인 대신 공개용 이름이 보일 수 있습니다.
- 기록은 메모리에만, 최근 약 2,000개씩 남고 앱을 끄면 사라집니다. 주소에 로그인 토큰이 들어 있을 수 있으니 공유할 때 주의하세요.

## 설정 항목

| 항목 | 기본값 | 설명 |
| --- | --- | --- |
| 앱 전용 VPN · 프록시 사용 | 꺼짐 | 이 앱에서 AppTunnel을 켭니다 |
| WKWebView 프록시 적용 | 켜짐 | 인앱 웹뷰(웹뷰로 띄우는 로그인 화면 포함)도 같은 터널로 보냅니다. Safari 화면으로 뜨는 로그인 창은 앱 밖에서 동작해 제외됩니다 |
| 로컬 / LAN 주소 예외 | 켜짐 | `localhost`, `.local`, `home.arpa`, 사설 IP(10/8, 172.16/12, 192.168/16, 169.254/16, fc00::/7, fe80::/10)는 직접 연결합니다. AirPlay, Chromecast, 로컬 기기용입니다. 앱 요청 종류에 따른 차이는 아래 [LAN 예외](#lan-예외) 참고 |
| 엄격 차단 모드 | 켜짐 | 터널이 준비되지 않았거나 실패하면 직접 연결하지 않고 막습니다. 끄면 이때 실제 IP로 연결될 수 있습니다 |
| 충돌 시 안전 모드 | 켜짐 | 앱이 시작 직후 연속 두 번 비정상 종료되면 다음 한 번은 확장 라우팅·미디어 터널링·WebRTC 차단·스트림 프록시·웹뷰 인스턴스 훅 없이 시작합니다. 그 실행 동안 이 기능들이 막던 연결은 실제 IP로 나갈 수 있으며, 엄격 차단을 켜 두었다면 그렇다고 알려 줍니다. 끄면 보호는 그대로지만 문제가 계속되면 앱이 계속 종료될 수 있습니다 |
| 확장 라우팅 | 켜짐 | WireGuard 모드에서 앱 자체 네트워크 엔진(Chromium/Cronet 등)의 소켓과 `NWConnection`도 터널로 보내고, QUIC(UDP/443)은 막아 TCP로 바꿉니다. 유튜브·유튜브 뮤직 같은 앱에 필요합니다 |
| 플로팅 빠른 설정 버튼 | 꺼짐 | 화면 가장자리에 상태 버튼을 띄웁니다 |
| WebRTC 차단 | 켜짐 | 웹뷰의 WebRTC와 STUN 포트를 막습니다. 웹 화상통화가 필요하면 끄세요 |
| 미디어(AVPlayer) 터널링 | 켜짐 | WireGuard 모드에서 시스템 플레이어가 받는 영상·음악(HLS 포함)도 터널로 보냅니다. 켜 두면 AirPlay로 넘긴 영상이 재생되지 않을 수 있습니다 |
| 연결 기록 (디버그) | 꺼짐 | 앱이 접속하는 주소를 이번 실행 동안 메모리에 기록합니다. 아래 [연결 기록](#연결-기록-디버그) 참고 |
| 자동 업데이트 확인 | 꺼짐 | 하루 한 번 새 버전이 있는지 확인합니다. 아래 [업데이트 확인](#업데이트-확인) 참고 |

플로팅 버튼을 뺀 모든 항목은 앱을 다시 실행해야 적용됩니다.

## 어떤 트래픽이 터널을 지나나

| 경로 | WireGuard 모드 | 외부 프록시 모드 |
| --- | --- | --- |
| `NSURLSession` (대부분의 앱 API 통신) | 터널 | 프록시 |
| `WKWebView` 인앱 웹뷰 | 터널 | 프록시 |
| `AVPlayer` 영상·음악 스트림 | 터널 (미디어 터널링) | 직접 연결 |
| Chromium/Cronet 등 앱 자체 소켓, `NWConnection` | 터널 (확장 라우팅) | `NWConnection`은 프록시, 소켓은 직접 연결 |
| `NSStream` / `CFStream` 소켓 스트림 | 터널 (SOCKS5) | SOCKS5 서버일 때 프록시 |
| 웹뷰 WebRTC (UDP) | 차단 (WebRTC 차단) | 차단 (WebRTC 차단) |
| QUIC / HTTP3 (UDP) | 차단, 앱이 TCP로 다시 연결 | `NSURLSession`은 TCP로 고정, 앱 자체 소켓은 직접 연결 |
| `localhost`, `.local`, `home.arpa` | 직접 연결 (LAN 예외) | 직접 연결 (LAN 예외) |
| 사설 IP | [LAN 예외](#lan-예외) 참고 | [LAN 예외](#lan-예외) 참고 |

다음은 앱 밖의 시스템 프로세스가 처리하므로 **앱 단위로 터널링할 수 없습니다**: 푸시 알림(APNs), Safari 화면으로 뜨는 창(`SFSafariViewController`, `ASWebAuthenticationSession` 로그인), 패스키·Apple Pay·StoreKit·iCloud 같은 시스템 서비스, 다른 앱 열기. AppTunnel은 이런 기능에 간섭하지 않으며 앱 확장(`.appex`) 프로세스에서는 동작하지 않습니다.

### LAN 예외

`로컬 / LAN 주소 예외`를 켜 두면(기본값) 사설 IP는 이렇게 처리됩니다.

- **앱 자체 소켓, `AVPlayer`, 소켓 스트림**: 모든 사설 IP로 직접 연결합니다.
- **`NSURLSession`, `NWConnection`, 웹뷰 (WireGuard 모드)**: 기기가 지금 연결된 네트워크와 같은 대역의 사설 IP만 직접 연결합니다. 응답하는 기기가 없으면 터널로 다시 시도합니다. 다른 대역의 사설 IP는 WireGuard 서버 뒤의 사설망일 수 있어 터널로 보냅니다.
- **`NSURLSession`, `NWConnection`, 웹뷰 (외부 프록시 모드)**: 사설 IP도 프록시로 보냅니다.

집과 지금 있는 곳의 공유기가 같은 대역(예: `192.168.0.x`)을 쓰고 같은 주소에 다른 기기가 있으면 그 기기로 연결됩니다. 항상 WireGuard 서버 쪽으로 보내려면 이 설정을 끄세요.

## 안정성 기능

- **자동 복구**: iOS가 백그라운드에서 회수한 로컬 소켓을 앱이 다시 활성화될 때 즉시 다시 엽니다. 연결 시도에 WireGuard 응답이 10초간 전혀 없거나 세션이 만료된 채 송신만 계속되면 WireGuard UDP 소켓도 자동으로 재바인딩합니다.
- **터널 DNS 리졸버**: 프로필의 DNS 서버로 터널 안에서 직접 조회합니다. TTL 기반 캐시(정상 30초~10분, 없는 도메인 최대 2분), 같은 이름 동시 조회 합치기, 0.7초부터 재전송, 잘린 응답의 TCP 재조회를 지원합니다. 주소가 여러 개면 1.5초 간격으로 겹쳐 연결을 시도합니다.
- **안전 모드**: AppTunnel이 켜진 상태에서 앱이 연속 두 번 시작 직후 종료되면, 다음 실행은 확장 라우팅·미디어 터널링·웹뷰 연동 없이 시작하고 화면에 알립니다. 정상 실행 후 자동으로 해제됩니다. 5분 안에 이어진 실행만 연속으로 세며, 백그라운드에서 정상 실행된 경우는 세지 않습니다.
- **재시동 직후 실행**: 기기를 다시 켠 뒤 첫 잠금 해제 전에는 iOS가 앱을 백그라운드에서 미리 실행하기도 합니다(VoIP 푸시, 라이브 액티비티, 프리워밍). 이때는 설정과 키체인을 읽을 수 없어서, 사용자가 나중에 그 프로세스를 그대로 열면 AppTunnel이 꺼진 채였습니다. 이제 엄격 차단을 켠 앱은 그 실행 동안 연결을 막고, 그렇지 않은 앱은 터널 없이 동작 중이라고 알립니다. 둘 다 앱을 다시 실행하면 정상 연결됩니다. 이를 위해 켜짐·엄격 차단·확장 라우팅 여부만 데이터 보호 없는 작은 파일(`Library/AppTunnel.launch`)에 함께 저장합니다.
- **다른 트윅과의 공존**: 이미 같은 함수를 후킹한 트윅이 있으면 그 위에 연결하고, 재귀 호출을 막습니다.

## 업데이트 확인

`설정 → 정보`에서 `지금 업데이트 확인`을 누르거나 `자동 업데이트 확인`을 켜면, 저장소 `main` 브랜치의 [`control`](https://raw.githubusercontent.com/hooray804/AppTunnel/refs/heads/main/control) 파일에서 `Version:` 값만 받아 현재 버전과 비교합니다.

- 자동 확인은 AppTunnel이 켜진 앱이 화면에 나올 때, 마지막 확인 후 24시간이 지났으면 몇 초 뒤 한 번 실행합니다. 터널(또는 외부 프록시)이 연결된 상태이고 앱이 여전히 화면에 있을 때만 요청하며, 그렇지 않으면 다음에 화면에 나올 때 다시 봅니다. 요청이 실패하면 1시간 뒤 다시 시도합니다.
- 새 버전을 찾으면 앱이 화면에 있을 때 버전마다 한 번 알림을 띄우고, `정보` 섹션에 `새 버전 받기`가 나타나 릴리스 페이지로 이동합니다. 설치는 직접 해야 합니다(dylib을 다시 주입하거나 deb 설치).
- 요청은 앱의 다른 요청과 마찬가지로 터널(또는 프록시)을 거치며, 버전 번호 외에는 아무것도 주고받지 않습니다.

## 진단과 문제 해결

설정 화면의 `연결 진단 실행`은 터널 DNS와 HTTPS 연결을 확인하고, `상세 진단 리포트 보기`는 아래 같은 리포트를 보여줍니다(복사 가능). 문제를 제보할 때 리포트를 함께 붙여 주세요.

| 리포트 줄 | 의미 |
| --- | --- |
| `WireGuard: handshake Ns ago` | 마지막 핸드셰이크 이후 시간. 트래픽이 있을 때 2~3분을 넘기면 서버와 통신이 안 되는 상태입니다 |
| `Proxy: ... failed / dnsErr` | 실패한 연결 수와 그중 이름 조회 실패 수 |
| `DNS: ... not found / failed` | `not found`는 DNS 서버가 "없는 도메인"이라고 답한 경우(광고 차단 DNS가 막은 도메인 포함), `failed`는 시간 초과 등 실제 조회 실패입니다 |
| `Watchdog: healed / relistens / rebinds` | 자동 복구 횟수 |
| `SafeMode: yes` | 안전 모드로 시작함 |
| `Profile: ... keychain ...` | 프로필 사용 여부, 저장된 프로필 수, 키체인 공유 여부, 연결 기록 사용 여부 |
| `Blocked: ...` | 사용자가 고칠 수 있는 차단 이유(예: 선택한 프로필이 삭제됨) |

**자주 묻는 문제**

- **설정이 열리지 않아요**: 앱 화면이 떠 있는 상태에서 볼륨 버튼을 1초 정도 간격 안에 업·다운·업·다운 누르세요. 다른 오디오 앱이 볼륨을 독점 중이면 인식이 늦을 수 있습니다. AppTunnel을 아직 켜지 않은 앱에서는 다른 앱의 음악이 재생되는 동안 단축 입력이 동작하지 않을 수 있습니다(그 앱이 원래 쓰던 소리 설정을 바꾸지 않기 위해서입니다). 제어 센터에서 음악을 멈추고 앱으로 돌아와 다시 누르세요. 플로팅 버튼을 켜 두면 더 쉽게 열 수 있습니다.
- **켰는데 IP가 그대로예요**: 설정 변경 후 앱을 완전히 종료하고 다시 실행했는지 확인하세요.
- **`dnsErr`가 많아요**: `DNS:` 줄의 `failed`가 0이면 터널 문제가 아닙니다. 프로필의 DNS 서버가 광고·추적 도메인을 차단하면 이렇게 보이며, 페이지가 정상이면 무시해도 됩니다.
- **영상이 재생되지 않아요**: `확장 라우팅`과 `미디어 터널링`이 켜져 있는지 확인하세요. AirPlay 재생만 안 된다면 미디어 터널링을 꺼야 합니다.
- **한동안 쓰다 보면 연결이 끊겨요**: 대부분 자동 복구되지만, 계속 안 되면 `터널 소켓 수동 재바인딩`을 누르고 리포트를 제보해 주세요.

## 알려진 한계

- **웹뷰용 로컬 프록시에는 인증이 없습니다.** WebKit은 프록시에 인증 정보를 보내지 않아서(SOCKS5는 "인증 없음"만 제안하고, HTTP CONNECT는 `Proxy-Authorization`을 빼고 보냄) `WKWebView`용 로컬 프록시는 인증 없이 열려 있습니다. 앱의 다른 요청이 쓰는 로컬 프록시는 실행마다 새로 만든 임의의 인증 정보로 보호됩니다. 이 포트는 `127.0.0.1`에만 열리지만, 앱이 실행 중일 때 같은 기기의 다른 앱이 포트를 찾아내면 이 터널을 거쳐 접속할 수 있습니다. 여기에는 WireGuard 서버 뒤의 사설망과, LAN 예외를 켰을 때 지금 연결된 로컬 네트워크도 포함됩니다. iOS에서는 접속한 쪽이 어느 앱인지 확인할 방법이 없어 막지 않았습니다. 신뢰하지 않는 앱이 설치된 기기에서 사설망이 연결된 WireGuard 서버를 쓴다면, 서버 쪽에서 이 클라이언트가 접근할 수 있는 범위를 제한하세요.
- **확장 라우팅으로 보내는 앱 자체 소켓의 이름 조회는 터널 밖에서 일어납니다.** Chromium/Cronet 같은 엔진은 시스템 리졸버로 주소를 먼저 얻은 뒤 그 IP로 연결하고, AppTunnel은 그 연결을 터널로 돌립니다. 시스템 리졸버는 앱 밖의 시스템 프로세스라서 그 DNS 조회는 기기의 일반 네트워크로 나갑니다. `NSURLSession`과 웹뷰 요청은 도메인을 그대로 넘기므로 터널 안의 DNS로 조회됩니다. 앱이 공용 DNS 서버(UDP 53번)로 직접 보내는 조회도 막지 않습니다. 막아도 앱이 시스템 리졸버로 넘어갈 뿐 조회가 터널 밖으로 나가는 것은 같고, 자체 리졸버를 쓰는 앱만 이름 조회가 깨지기 때문입니다.
- 앱 밖의 시스템 프로세스가 처리하는 통신(푸시 알림, iCloud 등)은 터널을 지나지 않습니다. 자세한 내용은 [어떤 트래픽이 터널을 지나나](#어떤-트래픽이-터널을-지나나)를 참고하세요.

## 개인정보

- AppTunnel은 분석·추적 코드를 포함하지 않으며 개발자에게 어떤 데이터도 보내지 않습니다.
- 사용자가 진단 버튼을 누를 때만 터널을 통해 `www.cloudflare.com/cdn-cgi/trace`(출구 IP·국가)와 `www.google.com/generate_204`(HTTPS 연결 확인)에 접속합니다.
- 연결 기록은 직접 켰을 때만 동작하며, 메모리에만 남고 어디로도 보내지 않습니다.
- 업데이트 확인은 직접 누르거나 자동 확인을 켰을 때만 `raw.githubusercontent.com`에서 `control` 파일을 받습니다.
- 앱과 엔진 사이의 로컬 프록시는 `127.0.0.1`에만 열리며, 실행할 때마다 새로 만든 임의의 인증 정보로 보호됩니다(웹뷰용 포트는 예외, [알려진 한계](#알려진-한계) 참고).

## 직접 빌드하기

필요한 것: [Theos](https://theos.dev)(rootless), iOS SDK, `engine/go.mod`에 적힌 버전의 Go.

```bash
# 1) Go 엔진을 iOS arm64 정적 라이브러리로 빌드 (macOS에서는 Xcode SDK를 자동으로 찾음)
bash engine/build-engine.sh
# Linux에서는 IOS_SDK=<SDK 경로> CLANG=<Theos clang 경로>를 지정

# 2) dylib과 deb 패키지 빌드
make package FINALPACKAGE=1 THEOS_PACKAGE_SCHEME=rootless
```

버전은 `control` 파일의 `Version:` 한 곳에서 관리되며 설정 화면과 진단 리포트에 커밋 해시와 함께 표시됩니다. 릴리스는 `v<Version>` 태그(예: `v1.2.0`, 프리릴리스는 `v1.2.0-beta1`)로 만들며, 태그와 `control`의 버전이 다르면 `Release AppTunnel` 워크플로가 빌드 전에 멈춥니다.

`control`의 버전은 릴리스할 때 올리세요. 자동 업데이트 확인이 `main` 브랜치의 `control`을 보기 때문에, 미리 올려 두면 아직 릴리스되지 않은 버전을 사용자에게 알리게 됩니다.

릴리스 노트는 두 가지 방법으로 쓸 수 있습니다.

- `.github/release-notes/<태그>.md` 파일(예: `.github/release-notes/v1.2.0.md`)을 커밋해 두면 그 내용이 본문이 됩니다. 태그를 푸시해서 릴리스할 때는 이 방법만 쓸 수 있습니다.
- Actions에서 `Release AppTunnel`을 직접 실행할 때 `release_notes` 칸에 적을 수 있습니다(Markdown, 줄바꿈은 `\n`). 위 파일이 있으면 파일이 우선합니다.

`generate_notes`(기본 켜짐)를 켜 두면 GitHub이 만든 변경 목록이 본문 뒤에 붙습니다.

테스트:

```bash
cd engine
go vet ./... && go test -race ./...     # 실제 WireGuard 두 개를 이어 붙인 종단 간 테스트 포함
cd ..
cc -std=c11 -fsanitize=address,undefined -Isrc tests/socket_policy_test.c src/ATNSocketPolicy.c -lpthread -o /tmp/sp && /tmp/sp
cc -std=c11 -fsanitize=address,undefined -Isrc tests/volume_sequence_test.c src/ATNVolumeSequence.c -o /tmp/vs && /tmp/vs
cc -std=c11 -fsanitize=address,undefined -Isrc tests/version_test.c src/ATNVersion.c -o /tmp/vt && /tmp/vt
cc -std=c11 -fsanitize=address,undefined -Isrc tests/launch_guard_test.c src/ATNLaunchGuard.c -o /tmp/lg && /tmp/lg
```

CI는 Theos와 pyzule-rw(`Inject IPA`)를 실행할 때마다 정확한 커밋 하나로 고정해 받고, 그 커밋을 실행 요약(Summary)에 남깁니다. 저장소 변수(`Settings → Secrets and variables → Actions → Variables`)에 `THEOS_COMMIT`, `PYZULE_COMMIT`(40자리 커밋 SHA)을 넣으면 그 커밋만 씁니다. 넣지 않으면 그때의 `master`/`main`을 씁니다. Theos 설치 스크립트가 받는 툴체인과 SDK는 그 스크립트가 정한 최신판입니다.

Go 의존성을 바꿨다면 `engine/`에서 `go run ./tools/notices`로 `THIRD_PARTY_NOTICES.txt`를 다시 만드세요. CI가 최신 여부를 검사합니다.

## 프로젝트 구조

```text
AppTunnel/
├── engine/                       # Go 엔진 (사용자 공간 WireGuard + 로컬 프록시)
│   ├── config.go                 # .conf 파서·검증, UAPI 생성
│   ├── tunnel.go                 # wireguard-go + gVisor netstack 터널, 워치독
│   ├── resolver.go / dialer.go   # 터널 DNS 리졸버, 다중 주소 연결
│   ├── connlog.go                # 연결 기록 (SNI·HTTP 주소 추출)
│   ├── socks5.go / httpconnect.go# 인증 SOCKS5 / HTTP CONNECT 프록시
│   ├── redirect.go / aux.go      # 소켓 투명 리다이렉트, WebKit 전용 리스너
│   ├── listener_park.go          # 터널 시작 실패 중 로컬 포트 유지
│   ├── lan.go                    # LAN 예외 (사설 IP 직접 연결 판정)
│   ├── media.go                  # AVPlayer용 로컬 미디어 프록시 (HLS 재작성)
│   ├── capi.go                   # C ABI (c-archive)
│   ├── tools/notices/            # THIRD_PARTY_NOTICES 생성기
│   ├── *_test.go                 # 단위·종단 간 테스트
│   └── build-engine.sh           # iOS arm64 정적 라이브러리 빌드
├── src/                          # Objective-C++ 트윅
│   ├── ATNCore.h / .mm           # 런타임 후킹, 키체인·프로필, 상태·진단
│   ├── ATNDebugLog.mm            # 연결 기록 (디버그)
│   ├── ATNUpdate.mm              # 업데이트 확인
│   ├── ATNVersion.h / .c         # 버전 비교, control 파싱
│   ├── ATNLaunchGuard.h / .c     # 시작 직후 연속 종료 판정 (안전 모드)
│   ├── ATNSocketHooks.h / .mm    # 앱 이미지 한정 소켓 함수 재바인딩
│   ├── ATNSocketPolicy.h / .c    # 소켓 리다이렉트·UDP 차단 정책
│   ├── ATNTriggerManager.h / .mm # 볼륨 버튼 단축 입력, 플로팅 버튼
│   ├── ATNVolumeSequence.h / .c  # 볼륨 입력 상태 기계
│   ├── ATNSettingsViewController.h / .mm  # 설정·진단 UI
│   └── ATNThirdPartyNotices.inc  # 앱 안에 표시하는 라이선스 고지 (생성 파일)
├── tests/                        # C 호스트 테스트
├── control / Makefile            # 패키지 정보(버전), Theos 빌드
├── THIRD_PARTY_NOTICES.txt       # 오픈소스 라이선스 고지 (생성 파일)
└── .github/workflows/build.yml   # 테스트·빌드·검증 CI
```

## 라이선스

AppTunnel은 [MIT License](LICENSE)로 배포됩니다.

배포되는 `AppTunnel.dylib`에는 다음 오픈소스 구성 요소가 정적으로 포함되어 있으며, 각 라이선스 전문과 저작권 고지는 [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt)와 앱 안의 `설정 → 정보 → 오픈소스 라이선스`에서 볼 수 있습니다.

| 구성 요소 | 라이선스 |
| --- | --- |
| [wireguard-go](https://git.zx2c4.com/wireguard-go) | MIT |
| [gVisor](https://github.com/google/gvisor) (netstack) | Apache-2.0 |
| [google/btree](https://github.com/google/btree) | Apache-2.0 |
| Go 표준 라이브러리·런타임, `golang.org/x/crypto`, `net`, `sys`, `time` | BSD-3-Clause |

dylib이나 deb를 다시 배포할 때는 `LICENSE`와 `THIRD_PARTY_NOTICES.txt`를 함께 제공해야 합니다.

"WireGuard"와 WireGuard 로고는 Jason A. Donenfeld의 등록 상표입니다. 그 밖의 앱·서비스 이름은 각 소유자의 상표이며, 호환성 설명을 위해서만 언급합니다. AppTunnel은 WireGuard 프로젝트와 관련이 없으며 공식 WireGuard 앱도 아닙니다. 서버나 VPN 서비스를 제공하지 않으므로 WireGuard 서버 또는 프록시 서버가 따로 있어야 합니다. 앱과 서비스의 이용약관 및 현지 법규를 지키는 것은 사용자의 책임입니다.
