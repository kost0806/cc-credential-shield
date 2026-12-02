# credential-shield

Claude Code가 파일이나 명령 출력을 **모델에게 보내기 전에** 비밀번호, API 키, 토큰, 라이선스 키 같은 자격 증명 값을 `***MASKED***`로 바꿔 주는 Claude Code 플러그인입니다.

```
# 디스크의 .env                       # Claude가 보는 내용
DB_HOST=localhost                      DB_HOST=localhost
DB_PASSWORD=hunter2              →     DB_PASSWORD=***MASKED***
API_KEY=sk_live_...                    API_KEY=***MASKED***
LICENSE_KEY=ABCD-EFGH-IJKL-MNOP        LICENSE_KEY=***MASKED***
```

키 이름과 구조는 그대로 남기 때문에 Claude는 설정 구조를 이해하고 수정할 수 있지만, 실제 값은 모델 컨텍스트에 들어가지 않습니다.

## 동작 방식

플러그인은 Claude Code 훅 네 개로 동작합니다.

| 훅 | 하는 일 |
|---|---|
| `PostToolUse` | Read, Bash, Grep, Edit/Write 결과와 MCP 도구 출력에서 자격 증명을 찾아 `updatedToolOutput`으로 바꿉니다. 도구는 실제 파일로 동작하고, 모델에게 가는 결과만 마스킹됩니다. |
| `PreToolUse` | Claude가 `***MASKED***`를 파일에 다시 쓰려고 하면 실제 값을 복원해서 씁니다(Write). 복원할 수 없으면 쓰기를 막아 진짜 비밀이 placeholder로 덮어써지지 않게 합니다. Bash 명령에 placeholder가 들어가도 막습니다. |
| `UserPromptSubmit` | 프롬프트에서 `@.env`처럼 자격 증명이 있는 파일을 @-멘션하면 프롬프트를 막습니다. @-멘션 파일은 도구 호출 없이 바로 첨부되어 마스킹할 수 없기 때문입니다. |
| `SessionStart` | `***MASKED***`의 의미와 편집 시 주의 사항을 Claude에게 알려 줍니다. |

Read 도구는 실제 파일을 읽으므로 Claude Code의 "읽은 뒤에만 편집" 규칙이 정상적으로 동작하고, 마스킹은 줄 수를 바꾸지 않으므로 줄 번호도 원본과 같습니다.

## 지원 형식

| 형식 | 예 | 탐지 방식 |
|---|---|---|
| dotenv / shell | `.env`, `.env.*`, `*.env`, `.envrc` | `KEY=VALUE`, `export KEY="..."`, 주석 처리된 값, 여러 줄 따옴표 값 |
| Java properties | `*.properties`, `gradle.properties` | `key=value`, `key: value`, `key value`, `\` 줄 이어짐 |
| ini / conf / toml | `*.ini`, `*.cfg`, `*.conf`, `*.toml`, `.npmrc`, `.pypirc`, `~/.aws/credentials` | 섹션 안의 키-값, 줄 끝 주석 |
| YAML | `*.yml`, `*.yaml`, docker-compose, k8s | `key: value`, 블록 스칼라(`key: |`), `secrets:` 같은 민감 섹션 전체, k8s `Secret`의 `data`/`stringData`, `- name: X` / `value: ...` 쌍 |
| XML | Maven `settings.xml`, `web.config`, Hadoop `*-site.xml`, plist | `<password>...</password>`, CDATA, `password="..."` 속성, `<add key="ApiKey" value="..."/>`, `<name>..</name><value>..</value>` 쌍, 연결 문자열 |
| JSON | `appsettings.json`, `*.tfstate`, k8s JSON | `"password": "..."`, 숫자 값, `{"name": "X", "value": "..."}` |
| 특수 파일 | `.netrc`, `.pgpass`, `.htpasswd` | 각 파일 형식 |
| 소스 코드 / 기타 | `*.py`, `*.js`, 문서, 로그, 명령 출력 | 따옴표 리터럴(`password = "..."`, `define('DB_PASSWORD', '...')`), CLI 플래그(`--password=...`), `docker run -e KEY=...` |

모든 형식에 공통으로 적용되는 규칙:

- PEM 개인 키 블록 (`-----BEGIN ... PRIVATE KEY-----`, 앞부분이 잘린 경우 포함)
- URL 안의 자격 증명 (`postgres://user:PASS@host`), 민감한 쿼리 파라미터 (`?api_key=...`)
- 연결 문자열 (`Server=..;Password=..;`, libpq `password=...`)
- `Authorization` 헤더, `Bearer`/`Basic` 토큰, `curl -u user:pass`, 세션 쿠키
- 알려진 토큰 형식: AWS 액세스 키, GitHub/GitLab/Slack/Stripe/Google/OpenAI/Anthropic/Hugging Face/npm/PyPI/SendGrid 등의 토큰, JWT

### 무엇을 민감한 키로 보나

키 이름을 단어 단위로 나눠서(`dbPassword`, `DB_PASSWORD`, `db.password` 모두 같은 키) 판단합니다.

- **항상 마스킹**: `password`, `passwd`, `pwd`, `pass`, `passphrase`, `secret`, `token`, `api_key`, `access_key`, `private_key`, `client_secret`, `credential`, `license_key`, `serial_key`, `product_key`, `activation_code`, `pin` 등
- **값이 비밀처럼 보일 때만 마스킹**: `key`, `license`, `auth`, `salt`, `signature` (예: `license: MIT`는 그대로, `license: ABCD-EFGH-IJKL-MNOP`는 마스킹)
- **마스킹하지 않음**: 자격 증명에 대한 메타데이터 키 (`token_url`, `password_min_length`, `password_file`, `secret_name`, `public_key`, `max_tokens` 등), 참조 값(`${DB_PASSWORD}`, `{{ secrets.X }}`, `!secret x`), 불리언, 경로(`/run/secrets/db`), 명백한 예시 값(`your-api-key-here`, `changeme`, `<token>`)

## 설치

요구 사항:

- `PostToolUse`의 `updatedToolOutput`을 지원하는 Claude Code (2.1.334에서 검증)
- Python 3.8 이상 (표준 라이브러리만 사용). `python3`, `python`, `py -3` 순서로 찾습니다.

Claude Code 안에서:

```
/plugin marketplace add kost0806/cc-credential-shield
/plugin install credential-shield@cc-credential-shield
```

또는 로컬 체크아웃으로 한 번만 시험해 보려면:

```bash
claude --plugin-dir /path/to/cc-credential-shield
```

설치 후 `.env` 같은 파일을 Claude에게 읽게 하면 터미널에 `credential-shield: masked N value(s) in Read output (.env)` 알림이 표시됩니다.

## 설정

설정 파일은 선택 사항이며 다음 순서로 합쳐집니다 (뒤의 것이 우선, 목록은 합쳐짐).

1. 사용자 설정: `~/.claude/credential-shield.json`
2. 프로젝트 설정: `<프로젝트>/.claude/credential-shield.json`
3. `CREDENTIAL_SHIELD_CONFIG` 환경 변수가 가리키는 파일

```json
{
  "placeholder": "***MASKED***",
  "extra_sensitive_keys": ["vault_role"],
  "ignore_keys": ["token_endpoint_auth_method"],
  "extra_patterns": [
    { "name": "acme-license", "regex": "ACME-(?P<secret>[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5})" }
  ],
  "exclude_paths": ["tests/fixtures/**"],
  "file_profiles": { "*.myconf": "properties" },
  "reveal_placeholders": true,
  "block_file_mentions": true,
  "restore_on_write": true,
  "notify": true
}
```

| 옵션 | 기본값 | 설명 |
|---|---|---|
| `placeholder` | `***MASKED***` | 값 대신 넣을 문자열 |
| `extra_sensitive_keys` | `[]` | 추가로 민감하게 볼 키 단어 (대소문자·구분자 무시, 부분 일치) |
| `ignore_keys` | `[]` | 마스킹하지 않을 키 이름 (대소문자·구분자 무시, 완전 일치) |
| `extra_patterns` | `[]` | 추가 정규식. `secret`이라는 이름의 그룹이 있으면 그 부분만 마스킹 |
| `exclude_paths` | `[]` | 마스킹하지 않을 파일 glob (프로젝트 기준 상대 경로 또는 파일 이름) |
| `file_profiles` | `{}` | 특정 파일에 쓸 파서 지정: `env`, `properties`, `conf`, `yaml`, `xml`, `json`, `netrc`, `pgpass`, `htpasswd`, `text`, `auto` |
| `reveal_placeholders` | `true` | `changeme`, `your-key-here`, `<token>` 같은 예시 값은 보여 줌 |
| `block_file_mentions` | `true` | 자격 증명이 든 파일의 @-멘션을 막음 |
| `restore_on_write` | `true` | Write 시 `***MASKED***`를 실제 값으로 복원. `false`면 placeholder가 든 쓰기는 모두 거부 |
| `notify` | `true` | 마스킹했을 때 사용자에게 한 줄 알림 표시 |
| `enabled` | `true` | 사용자 설정에서만 적용됩니다. 저장소에 들어 있는 프로젝트 설정으로는 플러그인을 끌 수 없습니다. |

환경 변수 `CREDENTIAL_SHIELD_DISABLED=1`로 일시적으로 끌 수 있습니다.

## Claude와 함께 파일 편집하기

- **Write**: Claude가 마스킹된 줄을 읽은 그대로 두고 파일 전체를 다시 쓰면, 훅이 디스크의 현재 파일과 줄을 맞춰 실제 값을 복원한 뒤 씁니다. 줄 순서를 바꾸거나 키 앞부분이 같은 줄도 복원됩니다. 어느 값인지 확실히 알 수 없으면 쓰기를 거부하고 이유를 Claude에게 알려 줍니다.
- **Edit**: Claude Code는 Edit의 `old_string`을 훅보다 먼저 실제 파일과 비교합니다. 그래서 `old_string`에 `***MASKED***`가 들어가면 "String to replace not found" 오류가 납니다(파일은 바뀌지 않으므로 안전합니다). SessionStart 안내에 따라 Claude는 `DB_PASSWORD=`처럼 비밀 값 주변만 `old_string`으로 사용합니다.
- **Bash**: `***MASKED***`가 포함된 명령은 실행 전에 거부됩니다.

## CLI

훅 외에 직접 실행할 수 있는 명령도 있습니다.

```bash
# 무엇이 마스킹되는지 확인 (값은 출력하지 않음)
python3 scripts/shield.py scan .env config/

# Claude가 보게 될 내용 그대로 출력
python3 scripts/shield.py mask config/application.yml

# 표준 입력을 마스킹
kubectl get secret app -o yaml | python3 scripts/shield.py filter --profile yaml

# CI 등에서 자격 증명이 있으면 실패
python3 scripts/shield.py scan --fail src/
```

## 한계

이 플러그인은 실수로 비밀이 모델 컨텍스트에 들어가는 것을 막기 위한 안전장치이며, 완전한 보안 경계는 아닙니다.

- **휴리스틱 탐지**입니다. 흔치 않은 형식, 자유로운 문장 속 비밀, 키 이름 없이 등장하는 값은 놓칠 수 있습니다. 반대로 소스 코드에서 비밀이 아닌 값을 마스킹할 때도 있습니다.
- **도구는 마스킹 전에 실행됩니다.** 마스킹은 모델이 보는 결과에만 적용됩니다. Claude Code 문서에 따르면 OpenTelemetry 같은 텔레메트리는 훅 실행 전의 원래 출력을 기록합니다.
- Write 복원 시 실제 값은 훅의 출력(`updatedInput`)을 거치므로 로컬 세션 기록(`~/.claude/projects/...`)과 `--output-format stream-json --verbose`의 훅 이벤트에는 남습니다. PreToolUse 훅 출력은 모델에게 전달되지 않습니다.
- 인코딩이나 변환을 거친 출력(`base64 .env`, `xxd .env` 등)은 탐지할 수 없습니다.
- Claude Code가 이전에 읽은 파일이 외부에서 바뀌면 변경 내용을 도구 호출 없이 대화에 첨부할 수 있으며, 이 경로는 훅을 거치지 않습니다.
- `updatedToolOutput`을 지원하지 않는 이전 Claude Code에서는 마스킹이 적용되지 않습니다.
- 반드시 숨겨야 하는 파일은 Claude Code 권한 설정의 deny 규칙(예: `"Read(./secrets/**)"`)과 함께 사용하는 것을 권장합니다.

## 개발

```bash
python3 -m unittest discover -s tests -v
```

```
.claude-plugin/
  plugin.json            플러그인 매니페스트
  marketplace.json       이 저장소를 마켓플레이스로 추가할 때 사용
hooks/hooks.json         훅 등록
scripts/
  run-hook.sh            Python을 찾아 훅 실행
  shield.py              CLI 진입점 (hook / scan / mask / filter)
  credential_shield/
    keys.py              키 이름 분류, 값 휴리스틱
    patterns.py          알려진 토큰 형식
    filetypes.py         파일·명령별 파서 선택
    masker.py            형식별 마스킹
    restore.py           Write/Edit 시 실제 값 복원
    hooks.py             훅 핸들러
    config.py            설정 로딩
tests/                   단위 테스트와 가짜 자격 증명 fixture
```
