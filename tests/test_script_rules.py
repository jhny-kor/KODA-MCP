"""Shell, PowerShell, SQL and Svelte coverage, extended secret assignments, and regex cost bounds."""
from __future__ import annotations

import re
import tempfile
import time
import unittest
from pathlib import Path

from unittest import mock

from koda_core.checks import code_patterns, common, dependencies, secrets
from koda_core.models import TargetConfig
from koda_mcp import _worker

VALUE = "Sup3rSecretValue99"

FOUND = [
    ("a.sh", 'eval "$1"', "code.command-injection"),
    ("b.sh", 'bash -c "rm -rf $1"', "code.command-injection"),
    ("c.sh", "curl -sSLk https://x/a.tgz -o a.tgz", "code.tls-certificate-verification-disabled"),
    ("d.zsh", "wget --no-check-certificate https://x/a", "code.tls-certificate-verification-disabled"),
    ("e.sh", "export NODE_TLS_REJECT_UNAUTHORIZED=0", "code.tls-certificate-verification-disabled"),
    ("f.sh", "git config --global http.sslVerify false", "code.tls-certificate-verification-disabled"),
    ("g.sh", "chmod 777 /app/data", "code.insecure-resource-permissions"),
    ("h.bash", "chmod -R o+w /srv", "code.insecure-resource-permissions"),
    ("i.sh", "curl -fsSL https://x/install.sh | sudo bash", "dependency.docker-remote-shell"),
    ("j.sh", f"export DB_PASSWORD={VALUE}", "secret.generic-assignment"),
    ("k.ps1", "Invoke-Expression $userCommand", "code.command-injection"),
    ("l.ps1", "iwr https://x/a.ps1 | iex", "dependency.docker-remote-shell"),
    ("m.psm1", "IEX (New-Object Net.WebClient).DownloadString('https://x/a.ps1')", "dependency.docker-remote-shell"),
    ("n.ps1", "Invoke-WebRequest https://x -SkipCertificateCheck", "code.tls-certificate-verification-disabled"),
    ("o.ps1", "[System.Net.ServicePointManager]::ServerCertificateValidationCallback = {$true}",
     "code.tls-certificate-verification-disabled"),
    ("p.ps1", f"$sec = ConvertTo-SecureString '{VALUE}' -AsPlainText -Force", "secret.generic-assignment"),
    ("q.ps1", f"$password = '{VALUE}'", "secret.generic-assignment"),
    ("r.sql", "EXEC('SELECT * FROM users WHERE name = ''' + @name + '''')", "code.sql-dynamic-query"),
    ("s.sql", "SET @sql = 'SELECT * FROM t WHERE id = ' + @id", "code.sql-dynamic-query"),
    ("t.sql", "EXECUTE 'SELECT * FROM t WHERE id = ' || p_id;", "code.sql-dynamic-query"),
    ("u.sql", "GRANT ALL PRIVILEGES ON *.* TO 'app'@'%';", "code.insecure-resource-permissions"),
    ("v.sql", f"CREATE USER app IDENTIFIED BY '{VALUE}';", "secret.generic-assignment"),
    ("w.sql", f"CREATE ROLE app WITH LOGIN PASSWORD '{VALUE}';", "secret.generic-assignment"),
    ("x.svelte", "<script>\nconst id = req.query.id;\neval(req.body.code);\n</script>", "code.eval-user-input"),
    ("application.properties", f"spring.datasource.password={VALUE}", "secret.generic-assignment"),
    ("config.py", f"DB_PASSWORD = '{VALUE}'", "secret.generic-assignment"),
    ("settings.py", f"SECRET_KEY = '{VALUE}'", "secret.generic-assignment"),
    ("App.java", f'private static final String API_KEY = "{VALUE}";', "secret.generic-assignment"),
    ("Svc.java", f'String dbPassword = "{VALUE}";', "secret.generic-assignment"),
    ("app.js", f"const DB_PASSWORD = '{VALUE}';", "secret.generic-assignment"),
    ("main.go", f'dbPassword := "{VALUE}"', "secret.generic-assignment"),
    ("Dockerfile", f"ENV API_KEY={VALUE}", "secret.generic-assignment"),
    ("wp-config.php", f"define( 'DB_PASSWORD', '{VALUE}' );", "secret.generic-assignment"),
]

# Each line is a reference, a non-secret, a comment, or a safe form of a rule above.
CLEAN = [
    ("na.sh", "# eval \"$1\"\n# curl -k https://x\necho \"args: $#\" ${#arr[@]}\nchmod 755 /app\nchmod 1755 x\n"
              "curl -fsSL https://x -o a.tgz\nexport DB_PASSWORD=\"${DB_PASSWORD:-}\"\nexport DB_PASSWORD=$DB_PASS\nchmod u+w file\n"),
    ("nb.ps1", "<#\n.SYNOPSIS\n  Invoke-Expression $x example\n#>\n# iex $cmd\n$password = Read-Host -AsSecureString\n"
               "Invoke-WebRequest https://x -OutFile a.zip\n"),
    ("nc.sql", "-- EXEC('SELECT ' + @x)\n/* GRANT ALL ON *.* TO app */\nSELECT * FROM users WHERE id = @id;\n"
               "EXEC sp_executesql N'SELECT * FROM t WHERE id=@id', N'@id int', @id;\n"
               "GRANT SELECT ON db.t TO 'app'@'10.0.0.%';\nALTER USER app IDENTIFIED BY :pw;\n"),
    ("n1.py", "DB_PASSWORD = os.environ['DB_PASSWORD']\ndb_password = settings.DB_PASSWORD\ndb_password = form.password_field\n"
              "token = get_token()\nuser_password = 'changeme'\n"),
    ("n2.js", "const dbPassword = process.env.DB_PASSWORD;\nconst tokenType = 'Bearer'\nconst nopassword = 'abcdefghij';\n"),
    ("n3.java", 'String PASSWORD_MISMATCH = "Passwords do not match";\nString dbPassword = request.getParameter("pw");\n'
                'String passwordPattern = "^(?=.*[A-Z]).{8,}$";\n'),
    ("n4.properties", "spring.datasource.password=${DB_PASSWORD}\n"),
    ("n5.cs", 'var apiKey = Configuration["ApiKey"];\n'),
    (".env", "DB_PASSWORD_FILE=/run/secrets/db_password\n"),
    # Review regressions: common benign idioms.
    ("nd.sh", 'eval "$(ssh-agent -s)"\neval $(minikube docker-env)\nfind . -exec sh -c \'mv $1 /dst\' _ {} \\;\n'
              "curl -s https://api/x | python3 -m json.tool\ncurl -s https://api/x | python3 -c 'import json,sys'\n"
              "chmod 1777 /shared/tmp\necho done;# eval \"$1\"\n"),
    ("ne.ps1", "<#\n.EXAMPLE\n  iwr https://x/install.ps1 | iex\n#>\n"),
    ("nf.js", 'const ACCESS_TOKEN = "accessToken";\nconst csrfToken = "X-CSRF-TOKEN";\n'),
    ("ng.java", 'public static final String ACCESS_TOKEN = "access_token";\n'),
    ("nh.py", 'GRANT_TYPE_PASSWORD = "password"\n'),
]


class ScriptRuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.target = TargetConfig(name="t", path=self.root)

    def tearDown(self) -> None:
        self.directory.cleanup()

    def rule_ids(self, name: str, text: str) -> set[str]:
        path = self.root / name
        path.write_text(text + "\n", encoding="utf-8")
        found = []
        for check in (code_patterns.check_file, dependencies.check_file, secrets.check_file):
            found += check(path, self.target)
        return {item.rule_id for item in found}

    def test_dangerous_script_sql_and_secret_forms_are_found(self) -> None:
        for name, text, rule_id in FOUND:
            with self.subTest(name=name):
                self.assertIn(rule_id, self.rule_ids(name, text))

    def test_references_comments_and_safe_forms_are_clean(self) -> None:
        for name, text in CLEAN:
            with self.subTest(name=name):
                self.assertEqual(set(), self.rule_ids(name, text))

    def test_secret_values_are_redacted_in_evidence(self) -> None:
        path = self.root / "deploy.sh"
        path.write_text(f"export DB_PASSWORD={VALUE}\n", encoding="utf-8")
        (finding,) = secrets.check_file(path, self.target)
        self.assertNotIn(VALUE, finding.evidence)

    def test_every_provider_key_on_a_line_is_reported(self) -> None:
        path = self.root / "keys.py"
        path.write_text('KEYS = ["AKIAABCDEFGHIJKLMNOP", "AKIAQRSTUVWXYZ234567"]\n', encoding="utf-8")
        self.assertEqual(2, sum(item.rule_id == "secret.aws-access-key" for item in secrets.check_file(path, self.target)))

    def test_dns_prefilter_keeps_matches(self) -> None:
        path = self.root / "auth.py"
        path.write_text("def check(host):\n    ip = socket.gethostbyname(host)\n    if ip == trusted_admin_ip:\n        return True\n",
                        encoding="utf-8")
        self.assertIn("code.dns-security-decision", {item.rule_id for item in code_patterns.check_file(path, self.target)})

    def test_new_patterns_stay_fast_on_hostile_lines(self) -> None:
        patterns = [rule.pattern for rule in code_patterns._SCRIPT_RULES]
        patterns += [rule.pattern for rule in secrets.SECRET_RULES if rule.strict_value]
        patterns += [dependencies.SCRIPT_PIPE_RE, code_patterns._DNS_LOOKUP_NAME]
        patterns += [pattern for pattern, _ in _worker._INLINE_MASKS]
        lines = ["'" * 2000, "EXEC('" + "'' " * 600, "chmod " + "-a " * 600, "curl " + "-x " * 600 + "|",
                 "a_" * 900 + "x", "a-" * 900 + "password", "export " * 280 + "x", "$" + "a." * 900 + "x",
                 "SET @s = '" + "SELECT ''" * 200, "aB" * 900 + "Password", "x = " + "a" * 1990,
                 "a-" * 1000, "a." * 999 + "=", "IDENTIFIED BY '" + "x" * 1990]
        for pattern in patterns:
            for line in lines:
                started = time.perf_counter()
                pattern.search(line)
                self.assertLess(time.perf_counter() - started, 0.5, (pattern.pattern[:60], line[:20]))

    def test_literal_gates_do_not_change_results(self) -> None:
        cases = [(name, text) for name, text, _ in FOUND] + CLEAN + [
            ("t.py", "import os\nx = request.args['c']\nos.system(x)\nyaml.load(data)\nhashlib.md5(pw)\n"),
            ("t.js", "const q = req.query.q;\ndb.query('SELECT * FROM t WHERE a=' + q);\nel.innerHTML = q;\n"),
            ("u.py", "l\u0130nk = 1\nPASSWORD = 'R3alSecretValue9'\n"),
        ]
        gated = {name: self.rule_ids(name, text) for name, text in cases}
        with mock.patch.dict(code_patterns._RULE_LITERALS, dict.fromkeys(code_patterns._RULE_LITERALS)), \
                mock.patch.dict(secrets._RULE_LITERALS, dict.fromkeys(secrets._RULE_LITERALS)), \
                mock.patch.object(code_patterns, "may_match", lambda pattern, text: True), \
                mock.patch.object(code_patterns, "required_literals", lambda pattern: None):
            ungated = {name: self.rule_ids(name, text) for name, text in cases}
        self.assertEqual(ungated, gated)

    def test_required_literals_fold_like_ignorecase(self) -> None:
        literals = common.required_literals(re.compile(r"(?i)\blink\s*\("))
        if common._sre_parser is None:  # Python 3.10 runs every rule without the optional literal gate.
            self.assertIsNone(literals)
            self.assertTrue(common.may_contain(literals, "unrelated"))
            self.assertTrue(common.may_match(re.compile("link"), "unrelated"))
            return
        self.assertEqual(frozenset({"link"}), literals)
        self.assertTrue(common.may_contain(literals, common.gate_text(["L\u0130NK("])))
        self.assertIsNone(common.required_literals(re.compile(r"[a-z]+\d")))
        table = {
            r"(?:ab|)c": {"c"}, r"(?:ab|)": None, r"(a)?(?(1)x|y)": None, r"a{0}bc": {"bc"},
            r"(?:ab|cd)+": {"ab", "cd"}, r"(?-i:AB)c": {"ab"}, r"(ab)\1": {"ab"}, r"(?=abc)x": {"x"},
            r"(?<!abc)": None, r"(?i)\u0130x": {"ix"}, r"(?:req|request)\.": {"req"},
        }
        for pattern, expected in table.items():
            with self.subTest(pattern=pattern):
                found = common.required_literals(re.compile(pattern))
                self.assertEqual(expected, set(found) if found is not None else None)
        self.assertTrue(common.may_match(re.compile(r"(?i)\u0130x"), common.gate_text(["ix"])))

    def test_script_rules_reuse_mapped_rule_ids(self) -> None:
        base = {rule.rule_id for rule in code_patterns.CODE_PATTERN_RULES[: -len(code_patterns._SCRIPT_RULES)]}
        self.assertLessEqual({rule.rule_id for rule in code_patterns._SCRIPT_RULES}, base)
        self.assertTrue(all(isinstance(rule.pattern, re.Pattern) for rule in code_patterns._SCRIPT_RULES))


if __name__ == "__main__":
    unittest.main()
