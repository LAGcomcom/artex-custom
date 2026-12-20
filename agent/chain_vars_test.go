package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/arsenal"
	"github.com/Autumn-27/artex/db"
)

// A chain spans calls, so vars have to merge in a fixed order: what the call
// says now beats what an earlier call remembered, and a probe's own extraction
// beats both. The provenance map is what tells the model which is evidence.
func TestMergeChainVarsPrecedence(t *testing.T) {
	saved := map[string]string{"WRITE_DIR": "/var/lib/redis", "PAYLOAD": "old"}
	arg := map[string]string{"WRITE_DIR": "/var/spool/cron", "USER": ""}

	values, from := mergeChainVars(
		chainVarLayer{from: chainVarFromSaved, vars: saved},
		chainVarLayer{from: chainVarFromArg, vars: arg},
	)
	if values["WRITE_DIR"] != "/var/spool/cron" {
		t.Fatalf("WRITE_DIR = %q, want the call's value", values["WRITE_DIR"])
	}
	if values["PAYLOAD"] != "old" {
		t.Fatalf("PAYLOAD = %q, want the remembered value to survive a partial vars argument", values["PAYLOAD"])
	}
	if _, ok := values["USER"]; ok {
		t.Fatalf("an empty value must not erase or create USER: %v", values)
	}
	if from["WRITE_DIR"] != chainVarFromArg || from["PAYLOAD"] != chainVarFromSaved {
		t.Fatalf("vars_from = %v", from)
	}
}

func TestApplyChainDefaultsOnlyWhenDocrootIsKnown(t *testing.T) {
	vars := map[string]string{}
	from := map[string]string{}
	applyChainDefaults(vars, from)
	if len(vars) != 0 {
		t.Fatalf("defaults without a docroot = %v", vars)
	}

	vars = map[string]string{"DOCROOT": "/var/www/html"}
	from = map[string]string{}
	applyChainDefaults(vars, from)
	if vars["WEBSHELL_NAME"] != "x.php" || vars["WEB_PATH"] != "/x.php" {
		t.Fatalf("defaults = %v", vars)
	}
	if from["WEB_PATH"] != chainVarFromDefault {
		t.Fatalf("provenance = %v", from)
	}

	// An explicit choice is never overwritten by a default.
	vars = map[string]string{"DOCROOT": "/var/www/html", "WEBSHELL_NAME": "s.php"}
	from = map[string]string{"WEBSHELL_NAME": chainVarFromArg}
	applyChainDefaults(vars, from)
	if vars["WEBSHELL_NAME"] != "s.php" || vars["WEB_PATH"] != "/s.php" {
		t.Fatalf("explicit name = %v", vars)
	}
}

func TestChainTargetHost(t *testing.T) {
	cases := map[string]string{
		"http://10.0.0.9:8080/app":  "10.0.0.9",
		"https://App.Example.com/x": "app.example.com",
		"10.0.0.9:3306":             "10.0.0.9",
		"10.0.0.9":                  "10.0.0.9",
		"":                          "",
	}
	for in, want := range cases {
		if got := chainTargetHost(in); got != want {
			t.Fatalf("chainTargetHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestChainCredentialVarsPrefersExactHostAndSkipsEmptyPassword(t *testing.T) {
	creds := []db.TaskCredential{
		{Domain: "example.com", Username: "parent", Password: "p1"},
		{Domain: "app.example.com", Username: "exact", Password: "p2"},
		{Domain: "app.example.com", Username: "note-only", Password: ""},
	}
	vars, label := chainCredentialVars(creds, "https://app.example.com/login")
	if vars["USER"] != "exact" || vars["PASSWORD"] != "p2" {
		t.Fatalf("picked %v, want the exact-host account with a password", vars)
	}
	if !strings.Contains(label, "app.example.com") {
		t.Fatalf("label = %q", label)
	}

	// A subdomain still matches its parent domain when nothing exact exists.
	vars, _ = chainCredentialVars(creds, "api.example.com")
	if vars["USER"] != "parent" {
		t.Fatalf("parent-domain fallback picked %v", vars)
	}
}

// Credentials are lent to a step that needs them but never merged into the run's
// vars, so they cannot be remembered.
func TestChainStepVarsBorrowsCredentialOnlyWhenNeeded(t *testing.T) {
	probe := arsenal.Probe{Protocol: "mysql", Query: "SELECT 1", User: "{{USER}}", Password: "{{PASSWORD}}"}
	vars := map[string]string{}
	stepVars, label := chainStepVars(probe, "10.0.0.9:3306", vars, map[string]string{"USER": "root", "PASSWORD": "p"}, "task_credentials:10.0.0.9")
	if stepVars["USER"] != "root" || label == "" {
		t.Fatalf("step vars = %v label = %q", stepVars, label)
	}
	if _, leaked := vars["PASSWORD"]; leaked {
		t.Fatal("the credential leaked into the run's vars")
	}

	// Supplied explicitly: the task account stays out of the way.
	given := map[string]string{"USER": "svc", "PASSWORD": "own"}
	stepVars, label = chainStepVars(probe, "10.0.0.9:3306", given, map[string]string{"USER": "root", "PASSWORD": "p"}, "task_credentials:10.0.0.9")
	if stepVars["USER"] != "svc" || label != "" {
		t.Fatalf("explicit vars were overridden: %v %q", stepVars, label)
	}
}

func TestChainVarIsSecret(t *testing.T) {
	for _, name := range []string{"PASSWORD", "password", "API_TOKEN", "session_key", "MY_SECRET"} {
		if !chainVarIsSecret(name) {
			t.Fatalf("%s should never be remembered", name)
		}
	}
	for _, name := range []string{"WRITE_DIR", "WRITE_FILE", "PAYLOAD", "SECURE_FILE_PRIV", "USER", "WEBSHELL_NAME"} {
		if chainVarIsSecret(name) {
			t.Fatalf("%s is not a credential", name)
		}
	}
}

func TestRedisConfigVarAndReply(t *testing.T) {
	if name, ok := redisConfigVar([]string{"CONFIG", "GET", "dir"}); !ok || name != "REDIS_DIR" {
		t.Fatalf("CONFIG GET dir = %q %v", name, ok)
	}
	if name, ok := redisConfigVar([]string{"config", "get", "dbfilename"}); !ok || name != "REDIS_DB_FILE" {
		t.Fatalf("CONFIG GET dbfilename = %q %v", name, ok)
	}
	if _, ok := redisConfigVar([]string{"GET", "dir"}); ok {
		t.Fatal("GET dir is not a CONFIG read")
	}
	if got := respArrayValue("dir" + crlf + "/var/lib/redis"); got != "/var/lib/redis" {
		t.Fatalf("respArrayValue = %q", got)
	}
	if got := respArrayValue("(nil)"); got != "" {
		t.Fatalf("a nil reply produced %q", got)
	}
}

func TestMySQLExtraVarsReadsResultColumns(t *testing.T) {
	body := "query: SELECT VERSION() AS version, @@secure_file_priv AS secure_file_priv, CURRENT_USER() AS current_user\n" +
		"columns: version, secure_file_priv, current_user\n" +
		"version=8.0.35 | secure_file_priv= | current_user=root@localhost\n"
	vars := mysqlExtraVars(body)
	if vars["MYSQL_VERSION"] != "8.0.35" {
		t.Fatalf("MYSQL_VERSION = %q", vars["MYSQL_VERSION"])
	}
	if vars["MYSQL_USER"] != "root@localhost" {
		t.Fatalf("MYSQL_USER = %q", vars["MYSQL_USER"])
	}
	if _, ok := vars["SECURE_FILE_PRIV"]; ok {
		t.Fatalf("an empty secure_file_priv must not become a variable: %v", vars)
	}

	second := "columns: datadir, basedir, plugin_dir, secure_file_priv\n" +
		"datadir=/var/lib/mysql/ | basedir=/usr/ | plugin_dir=/usr/lib/mysql/plugin/ | secure_file_priv=/var/www/html\n"
	vars = mysqlExtraVars(second)
	if vars["SECURE_FILE_PRIV"] != "/var/www/html" || vars["MYSQL_DATADIR"] != "/var/lib/mysql/" {
		t.Fatalf("second query vars = %v", vars)
	}

	if got := mysqlExtraVars("query: UPDATE x SET y=1\nrows_affected: 1\n"); got != nil {
		t.Fatalf("a non-result statement produced %v", got)
	}
}
