import base64
import re
import unittest

from helpers import PH, fixture, join
from credential_shield.config import Config
from credential_shield.filetypes import profile_for_command, profile_for_path
from credential_shield.masker import Masker

SECRET_RX = re.compile(r"Fixture-[A-Za-z0-9-]+|continued-15")


def secrets_in(text):
    return SECRET_RX.findall(text)


class FixtureTest(unittest.TestCase):
    """Every value named Fixture-* in tests/fixtures is a fake secret."""

    def setUp(self):
        self.m = Masker()

    def check(self, name, must_keep=(), expected_profile=None, extra_hidden=()):
        path, text = fixture(name)
        profile = profile_for_path(path, text)
        if expected_profile:
            self.assertEqual(profile, expected_profile)
        res = self.m.mask(text, profile)
        self.assertEqual(secrets_in(res.text), [], "%s leaked:\n%s" % (name, res.text))
        for hidden in extra_hidden:
            self.assertNotIn(hidden, res.text, name)
        for keep in must_keep:
            self.assertIn(keep, res.text, "%s lost %r:\n%s" % (name, keep, res.text))
        self.assertEqual(text.count("\n"), res.text.count("\n"), "line count changed for " + name)
        self.assertGreater(res.count, 0)
        return res

    def test_dotenv(self):
        self.check("sample.env", expected_profile="env", must_keep=(
            "APP_NAME=demo-app", "DB_HOST=127.0.0.1", "DB_USERNAME=app", "REDIS_PASSWORD=\n",
            "PASSWORD_MIN_LENGTH=12", "TOKEN_URL=https://auth.example.com/oauth/token",
            "SESSION_SECRET=${SESSION_SECRET_FROM_VAULT}", "STRIPE_KEY=your-stripe-key-here",
            "DB_PASSWORD=" + PH, "# DB_PASSWORD=" + PH, "postgres://app:" + PH + "@db:5432/app",
            'export JWT_SECRET="' + PH + '"', "MAIL_PASSWORD='" + PH + "'",
        ), extra_hidden=("FIXT-URE6-LICE-NSE7", "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA"))

    def test_properties(self):
        self.check("application.properties", expected_profile="properties", must_keep=(
            "spring.datasource.username=root", "app.license=Apache-2.0", "app.feature.enabled=true",
            "app.next=visible", "spring.mail.password : " + PH, "app.security.jwt-secret " + PH,
        ), extra_hidden=("FIXT-PROP-LICE-NSE1",))

    def test_maven_settings_xml(self):
        self.check("settings.xml", expected_profile="xml", must_keep=(
            "<username>deployer</username>", "<password>" + PH + "</password>",
            "<passphrase><![CDATA[" + PH + "]]></passphrase>", "<db.url>jdbc:postgresql://localhost/app</db.url>",
        ))

    def test_web_config(self):
        self.check("web.config", expected_profile="xml", must_keep=(
            '<add key="Theme" value="dark"/>', '<add key="ApiKey" value="' + PH + '"/>',
            "User Id=sa;Password=" + PH + ";", 'userName="mailer" password="' + PH + '"',
        ), extra_hidden=("FIXT-WEBC-ONFI-G032",))

    def test_hadoop_site_xml(self):
        self.check("hive-site.xml", must_keep=("<value>hive</value>", "<value>" + PH + "</value>"))

    def test_appsettings_json(self):
        self.check("appsettings.json", expected_profile="json", must_keep=(
            '"license": "MIT"', '"Issuer": "demo"', '"Port": 587', '"ExpiryMinutes": 60',
        ), extra_hidden=("482913",))

    def test_yaml(self):
        self.check("application.yml", expected_profile="yaml", must_keep=(
            "password: " + PH + "   # rotated monthly", "client-id: demo-client", "port: 8080",
            "username: app",
        ))

    def test_docker_compose(self):
        self.check("docker-compose.yml", must_keep=("POSTGRES_USER: app", "- LOG_LEVEL=info"))

    def test_k8s_secret(self):
        res = self.check("k8s/secret.yaml", must_keep=("name: app-secrets", "value: debug", "type: Opaque"))
        self.assertNotIn("YXBwLXVzZXI=", res.text)
        self.assertNotIn("Rml4dHVyZS1LOHMtRGF0YS04MQ==", res.text)

    def test_ini(self):
        self.check("config.ini", expected_profile="conf", must_keep=("host = localhost", "timeout = 30",
                                                                     "password = " + PH + " ; inline comment"))

    def test_npmrc(self):
        self.check(".npmrc", must_keep=("registry=https://registry.npmjs.org/", "always-auth=true"))

    def test_netrc(self):
        self.check(".netrc", expected_profile="netrc", must_keep=("login deploy password " + PH,))

    def test_pgpass(self):
        self.check(".pgpass", expected_profile="pgpass", must_keep=("db.example.com:5432:app:app:" + PH,))

    def test_python_settings(self):
        self.check("settings.py", expected_profile="text", must_keep=(
            'API_TOKEN = os.environ["API_TOKEN"]', "def login(user, password):",
            "check_password(password, user.password_hash)", 'raise ValueError("bad password")',
            "token = generate_token(user)", "password: str", "api_key: Optional[str] = None",
            '"HOST": "db"',
        ))


class FormatTest(unittest.TestCase):
    def setUp(self):
        self.m = Masker()

    def mask(self, text, profile="text"):
        return self.m.mask(text, profile).text

    def test_private_key_block(self):
        body = "\n".join(["MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + str(i) for i in range(5)])
        text = "-----BEGIN RSA PRIVATE KEY-----\n%s\n-----END RSA PRIVATE KEY-----\nafter" % body
        out = self.mask(text)
        self.assertNotIn("MIIEvQ", out)
        self.assertIn("-----BEGIN RSA PRIVATE KEY-----", out)
        self.assertIn("after", out)
        self.assertEqual(out.count("\n"), text.count("\n"))

    def test_private_key_without_begin(self):
        text = "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4\nZm9vYmFyYmF6cXV4Zm9vYmFyYmF6\n-----END PRIVATE KEY-----\n"
        self.assertNotIn("Zm9v", self.mask(text))

    def test_single_line_pem_in_json(self):
        text = '{"private_key_pem": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADAN\\n-----END PRIVATE KEY-----\\n"}'
        self.assertNotIn("MIIEvQ", self.mask(text, "json"))

    def test_public_certificate_untouched(self):
        text = "-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIE\n-----END CERTIFICATE-----\n"
        self.assertEqual(self.mask(text), text)

    def test_token_patterns(self):
        tokens = [
            join("AKIA", "IOSFODNN7", "EXAMPLE"),
            join("ghp_", "a" * 36),
            join("github_pat_", "B" * 30),
            join("glpat-", "c" * 20),
            join("xoxb-", "123456789012-", "abcdefghij"),
            join("AIza", "S" * 35),
            join("sk_", "live_", "d" * 24),
            join("sk-", "ant-", "e" * 30),
            join("sk-", "proj-", "f" * 40),
            join("hf_", "g" * 34),
            join("npm_", "h" * 36),
            join("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", ".", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
        ]
        for tok in tokens:
            out = self.mask("value: %s and more" % tok)
            self.assertNotIn(tok, out, tok)
            self.assertIn("and more", out)

    def test_webhook_keeps_host(self):
        url = join("https://hooks.slack.com/services/", "T00000000/B00000000/", "X" * 24)
        out = self.mask("notify: " + url)
        self.assertIn("https://hooks.slack.com/services/" + PH, out)

    def test_url_credentials(self):
        out = self.mask("mongodb+srv://admin:Top-Secret-1@cluster0.example.net/db")
        self.assertEqual(out, "mongodb+srv://admin:" + PH + "@cluster0.example.net/db")
        self.assertEqual(self.mask("https://user:${PASS}@host"), "https://user:${PASS}@host")

    def test_url_query_parameters(self):
        out = self.mask("https://api.example.com/v1?api_key=QWERTY123456&page=2")
        self.assertIn("api_key=" + PH, out)
        self.assertIn("page=2", out)

    def test_connection_strings(self):
        out = self.mask('cs = "Data Source=srv;Initial Catalog=db;User ID=sa;Password=Pa55w0rd!;"')
        self.assertIn("Password=" + PH + ";", out)
        self.assertIn("User ID=sa", out)
        out = self.mask("DSN: host=db port=5432 dbname=app user=app password=Pg-Secret-9")
        self.assertNotIn("Pg-Secret-9", out)

    def test_headers_and_cli(self):
        out = self.mask("curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345' -u admin:CurlPass1 https://x")
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz012345", out)
        self.assertNotIn("CurlPass1", out)
        out = self.mask("mysql --password=CliPass1 -h db\nmytool --api-key CliKey2 --verbose")
        self.assertNotIn("CliPass1", out)
        self.assertNotIn("CliKey2", out)
        self.assertIn("--verbose", out)
        self.assertEqual(self.mask("  --password PASSWORD   the password"), "  --password PASSWORD   the password")

    def test_docker_run_env(self):
        out = self.mask("docker run -e DB_PASSWORD=RunPass1 -e LOG_LEVEL=debug image")
        self.assertIn("DB_PASSWORD=" + PH, out)
        self.assertIn("LOG_LEVEL=debug", out)

    def test_code_literals(self):
        cases = {
            'password = "hunter2"': 'password = "' + PH + '"',
            "const apiKey = 'Abc123Xyz';": "const apiKey = '" + PH + "';",
            '$db_password = "p4ss";': '$db_password = "' + PH + '";',
            "define('DB_PASSWORD', 'wp-secret');": "define('DB_PASSWORD', '" + PH + "');",
            'props.setPassword("javaSecret")': 'props.setPassword("' + PH + '")',
            'os.environ["API_TOKEN"] = "envtok"': 'os.environ["API_TOKEN"] = "' + PH + '"',
        }
        for src, expected in cases.items():
            self.assertEqual(self.mask(src), expected, src)

    def test_code_false_positives(self):
        for src in (
            'if token.token_type.endswith("attrtext"):',
            'nobody = pwd.getpwnam("nobody")[2]',
            'authorization = self.headers.get("authorization")',
            "__all__ = ('Context', 'ContextVar', 'Token', 'copy_context')",
            "'HTTPPasswordMgr', 'HTTPPasswordMgrWithDefaultRealm',",
            'elif token == "async":',
            "credentials = '{0}:{1}'.format(user, passwd)",
            "    authkey=process.current_process().authkey,",
            "password = get_password()",
            'keyring.get_password("my-service", "alice")',
            "const level = token.readonly ? 'Read only token' : 'Publish token'",
            '<input type="password" name="password" placeholder="Password">',
            '"password": "Password"',
            "password: string;",
            "def __init__(self, passwd=None):",
            "COREPACK_ENABLE_AUTO_PIN=1",
            "log.info('token', 'creating')",
            "this.npm.config.delete('_token', 'user')",
        ):
            self.assertEqual(self.mask(src), src, src)

    def test_custom_pattern(self):
        cfg = Config()
        cfg.apply({"extra_patterns": [{"name": "acme", "regex": r"ACME-(?P<secret>[A-Z0-9]{12})"}]}, "test", True)
        out = Masker(cfg).mask("id ACME-ABCDEF123456 end").text
        self.assertEqual(out, "id ACME-" + PH + " end")

    def test_custom_placeholder(self):
        cfg = Config()
        cfg.apply({"placeholder": "<hidden>"}, "test", True)
        self.assertEqual(Masker(cfg).mask("PASSWORD=x1", "env").text, "PASSWORD=<hidden>")

    def test_idempotent(self):
        _, text = fixture("sample.env")
        once = self.m.mask(text, "env").text
        twice = self.m.mask(once, "env")
        self.assertEqual(once, twice.text)
        self.assertEqual(twice.count, 0)

    def test_crlf(self):
        out = self.mask("DB_PASSWORD=crlfpass\r\nHOST=x\r\n", "env")
        self.assertEqual(out, "DB_PASSWORD=" + PH + "\r\nHOST=x\r\n")

    def test_k8s_secret_data_decodes_to_fixture(self):
        # sanity check on the fixture itself
        self.assertEqual(base64.b64decode("Rml4dHVyZS1LOHMtRGF0YS04MQ==").decode(), "Fixture-K8s-Data-81")


class ProfileTest(unittest.TestCase):
    def test_paths(self):
        cases = {
            ".env": "env", ".env.local": "env", "prod.env": "env", ".env.example": "env",
            "application.properties": "properties", "config.yml": "yaml", "a/b/settings.xml": "xml",
            "web.config": "xml", "appsettings.json": "json", "setup.cfg": "conf", "pyproject.toml": "conf",
            ".npmrc": "conf", ".netrc": "netrc", ".pgpass": "pgpass", "main.py": "text", "README.md": "text",
            "terraform.tfstate": "json", "values.yaml.j2": "yaml",
        }
        for path, prof in cases.items():
            self.assertEqual(profile_for_path(path), prof, path)

    def test_sniff(self):
        self.assertEqual(profile_for_path("credentials", "[default]\naws_access_key_id = x\n"), "conf")
        self.assertEqual(profile_for_path("config", "<configuration/>"), "xml")

    def test_commands(self):
        self.assertEqual(profile_for_command("cat .env"), "env")
        self.assertEqual(profile_for_command("cat config/app.yml config/db.xml"), "auto")
        self.assertEqual(profile_for_command("printenv"), "env")
        self.assertEqual(profile_for_command("kubectl get secret app -o yaml"), "auto")
        self.assertEqual(profile_for_command("ls -la"), "text")


if __name__ == "__main__":
    unittest.main()
