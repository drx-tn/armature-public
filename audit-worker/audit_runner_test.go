// ==============================================================================
// ARMATURE V0.1 — PIPELINE D'AUDIT AUTOMATISÉ DE SMART CONTRACTS
// Fichier : armature-public/audit-worker/audit_runner_test.go
// ==============================================================================
// STANDARD DE DOCUMENTATION POUR UN NOVICE :
// Ce fichier contient les tests unitaires du Worker d'Audit 4-vCPU
// ("audit_runner.go"). Ils s'exécutent en moins d'une seconde sans appel réseau
// lors de "bash test_local_pc.sh" et garantissent les mécanismes critiques :
//   1. TestMatchesScopePathsPrecision :
//      Vérifie que le filtre de périmètre "scope_paths" ne confond jamais des
//      sous-chaînes ("core" ne doit pas matcher "encore/Foo.sol").
//   2. TestExtractSolidityCodeSnippetAndRemappings :
//      Vérifie l'extraction verbatim d'une fonction Solidity pour le Sidecar, le
//      blocage strict des traversées de répertoire ("../../etc/passwd") et la
//      génération automatique de "remappings.txt" pour les contrats Etherscan.
//   3. TestSanitizedChildEnvBlocksSecretsAndFS :
//      Prouve qu'aucune clé API ni secret HMAC ne passe dans l'environnement des
//      outils tiers et que FOUNDRY_FFI=false + FOUNDRY_FS_PERMISSIONS=[] sont posés.
//   4. TestWorkerExtractGeminiResponseText :
//      Garantit le filtrage des blocs "thought: true" et la détection de troncature.
//   5. TestSelectSolcEntrypointFiles :
//      Vérifie que Slither en mode "solc" sélectionne les vrais contrats métier
//      locaux (hors interfaces et dépendances "@openzeppelin/").
//   6. TestCollectProtocolDocsContext :
//      Vérifie la lecture confinée de README.md et scope.txt pour l'audit Multi-Passes.
//   7. TestParseAderynJSON :
//      Vérifie le filtrage par périmètre et la promotion Rang 0 des signaux Aderyn.
// ==============================================================================

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMatchesScopePathsPrecision vérifie que le filtre "scope_paths" exige une
// correspondance exacte de dossier ou de fichier sans faux positifs sur sous-chaînes.
func TestMatchesScopePathsPrecision(t *testing.T) {
	if !matchesScopePaths("contracts/core/Vault.sol", []string{"contracts/core"}) {
		t.Fatal("expected directory prefix match")
	}
	if !matchesScopePaths("contracts/core/Vault.sol", []string{"Vault.sol"}) {
		t.Fatal("expected filename suffix match")
	}
	if matchesScopePaths("contracts/encore/Foo.sol", []string{"core"}) {
		t.Fatal("false positive substring match on 'encore' for scope 'core'")
	}
	if matchesScopePaths("contracts/NotAVault.sol", []string{"Vault.sol"}) {
		t.Fatal("false positive substring match on 'NotAVault.sol' for scope 'Vault.sol'")
	}
}

// TestExtractSolidityCodeSnippetAndRemappings vérifie l'extraction enrichie
// (variables d'état + modificateurs + fonction, sans fuite d'autres fonctions),
// le blocage des traversées ".." et la génération auto de "remappings.txt".
func TestExtractSolidityCodeSnippetAndRemappings(t *testing.T) {
	dir := t.TempDir()
	srcDir := filepath.Join(dir, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ozDir := filepath.Join(dir, "@openzeppelin", "contracts")
	if err := os.MkdirAll(ozDir, 0o755); err != nil {
		t.Fatal(err)
	}

	solContent := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract Vault {
    mapping(address => uint256) public balances;
    address public immutable admin;

    modifier onlyAdmin() {
        require(msg.sender == admin, "forbidden");
        _;
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "low");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "fail");
        balances[msg.sender] -= amount;
    }
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "Vault.sol"), []byte(solContent), 0o644); err != nil {
		t.Fatal(err)
	}

	snippet := extractSolidityCodeSnippet(dir, "src/Vault.sol", "withdraw(uint256)")
	if !strings.Contains(snippet, "function withdraw(uint256 amount)") {
		t.Fatalf("expected withdraw function in snippet, got:\n%s", snippet)
	}
	if !strings.Contains(snippet, "mapping(address => uint256) public balances;") || !strings.Contains(snippet, "modifier onlyAdmin()") {
		t.Fatalf("expected contract state & modifiers header in enriched snippet, got:\n%s", snippet)
	}
	headerPart := strings.Split(snippet, "// [Target Function]")[0]
	if strings.Contains(headerPart, "function deposit()") {
		t.Fatalf("unrelated function signature leaked into state/modifiers header:\n%s", headerPart)
	}

	// Path traversal attempt must return empty string
	if bad := extractSolidityCodeSnippet(dir, "../../etc/passwd", ""); bad != "" {
		t.Fatalf("expected empty snippet on path traversal, got %q", bad)
	}

	// Auto remappings for Etherscan @scope/ dirs
	generateEtherscanRemappings(dir)
	remaps, err := os.ReadFile(filepath.Join(dir, "remappings.txt"))
	if err != nil {
		t.Fatalf("remappings.txt not generated: %v", err)
	}
	if !strings.Contains(string(remaps), "@openzeppelin/=@openzeppelin/") {
		t.Fatalf("unexpected remappings.txt content: %q", string(remaps))
	}
}

// TestSanitizedChildEnvBlocksSecretsAndFS prouve qu'aucun secret API/HMAC ne
// fuite dans l'environnement des sous-processus tiers et que le verrouillage
// Foundry ("FOUNDRY_FFI=false", "FOUNDRY_FS_PERMISSIONS=[]") est actif.
func TestSanitizedChildEnvBlocksSecretsAndFS(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "secret-gemini-123")
	t.Setenv("WORKER_WEBHOOK_SECRET", "secret-hmac-456")
	t.Setenv("ETHERSCAN_API_KEY", "secret-eth-789")

	env := sanitizedChildEnv()
	joined := strings.Join(env, "\n")
	for _, secret := range []string{"secret-gemini-123", "secret-hmac-456", "secret-eth-789"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("secret leaked into child env: %s", secret)
		}
	}
	if !strings.Contains(joined, "FOUNDRY_FFI=false") || !strings.Contains(joined, "FOUNDRY_FS_PERMISSIONS=[]") {
		t.Fatalf("missing Foundry sandbox flags in child env: %s", joined)
	}
	if !strings.Contains(joined, "NO_COLOR=1") || !strings.Contains(joined, "CLICOLOR=0") {
		t.Fatalf("missing NO_COLOR=1 / CLICOLOR=0 in child env: %s", joined)
	}
}

// TestWorkerExtractGeminiResponseText vérifie le filtrage des blocs internes
// "thought: true" et la détection d'une réponse tronquée avant le JSON final.
func TestWorkerExtractGeminiResponseText(t *testing.T) {
	parts := []geminiContentPart{
		{Text: "Reasoning...", Thought: true},
		{Text: `{"findings":[]}`, Thought: false},
	}
	txt, ok := extractGeminiResponseText(parts)
	if !ok || txt != `{"findings":[]}` {
		t.Fatalf("unexpected result: ok=%v txt=%q", ok, txt)
	}
	_, ok = extractGeminiResponseText([]geminiContentPart{{Text: "Only thoughts", Thought: true}})
	if ok {
		t.Fatal("expected hasNonThought=false when only thought blocks are present")
	}
}

// TestSelectSolcEntrypointFiles vérifie que Slither en mode "solc" cible
// uniquement les contrats métier locaux (hors interfaces et "@openzeppelin/"),
// triés par taille décroissante.
func TestSelectSolcEntrypointFiles(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "contracts", "interfaces"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "@openzeppelin"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "contracts", "interfaces", "IVault.sol"), []byte("interface IVault {}"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "@openzeppelin", "ERC20.sol"), []byte("contract ERC20 {}"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "contracts", "CoreVault.sol"), []byte("contract CoreVault { uint256 public total; }"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "contracts", "Helper.sol"), []byte("contract Helper {}"), 0o644)

	files := selectSolcEntrypointFiles(dir, nil, 3)
	if len(files) != 2 {
		t.Fatalf("expected 2 non-interface local files, got %v", files)
	}
	if files[0] != "contracts/CoreVault.sol" {
		t.Fatalf("expected largest contract CoreVault.sol first, got %v", files)
	}
}

// TestCollectProtocolDocsContext vérifie la lecture confinée des fichiers
// racine "README.md" et "scope.txt" destinés à la Passe 1 Multi-Passes.
func TestCollectProtocolDocsContext(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Protocol Invariants\nTotal shares <= totalAssets."), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "scope.txt"), []byte("src/CoreVault.sol"), 0o644)

	docs := collectProtocolDocsContext(dir)
	if !strings.Contains(docs, "Total shares <= totalAssets.") {
		t.Fatalf("expected README.md content in docs context, got:\n%s", docs)
	}
	if !strings.Contains(docs, "src/CoreVault.sol") {
		t.Fatalf("expected scope.txt content in docs context, got:\n%s", docs)
	}
}

// TestParseAderynJSON vérifie le parsing des alertes High/Low Aderyn, le rejet
// des fichiers de test ou hors périmètre et la promotion Rang 0 des fichiers touchés.
func TestParseAderynJSON(t *testing.T) {
	raw := []byte(`{
		"high_issues": {
			"issues": [
				{
					"title": "Arbitrary transferFrom",
					"detector_name": "arbitrary-transfer-from",
					"instances": [
						{"contract_path": "src/Vault.sol", "line_no": 42},
						{"contract_path": "test/Vault.t.sol", "line_no": 10}
					]
				}
			]
		},
		"low_issues": {
			"issues": [
				{
					"title": "Centralization Risk",
					"detector_name": "centralization-risk",
					"instances": [
						{"contract_path": "src/other/Excluded.sol", "line_no": 8}
					]
				}
			]
		}
	}`)

	priority := make(map[string]bool)
	out := parseAderynJSON(raw, []string{"src/Vault.sol"}, priority)
	if !strings.Contains(out, "Aderyn Rust AST Signals:") || !strings.Contains(out, "arbitrary-transfer-from (src/Vault.sol:42)") {
		t.Fatalf("unexpected Aderyn parsed output:\n%s", out)
	}
	if strings.Contains(out, "Vault.t.sol") || strings.Contains(out, "Excluded.sol") {
		t.Fatalf("excluded or out-of-scope file leaked into Aderyn output:\n%s", out)
	}
	if !priority["src/vault.sol"] {
		t.Fatalf("expected src/vault.sol promoted to priorityFiles, got %+v", priority)
	}
}

// TestIsInterfaceSolidityFileContentAware vérifie que les contrats réels dont le
// nom commence par "I" + majuscule (ex. "IDOFactory.sol") ne sont pas relégués en
// Rang 2, tandis que les vraies interfaces ("IVault.sol") le sont bien.
func TestIsInterfaceSolidityFileContentAware(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "src"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "src", "IDOFactory.sol"), []byte("pragma solidity ^0.8.24;\ncontract IDOFactory {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "src", "IVault.sol"), []byte("pragma solidity ^0.8.24;\ninterface IVault { function deposit() external; }\n"), 0o644)

	if isInterfaceSolidityFile(dir, "src/IDOFactory.sol") {
		t.Fatal("real contract IDOFactory.sol must NOT be demoted as an interface")
	}
	if !isInterfaceSolidityFile(dir, "src/IVault.sol") {
		t.Fatal("real interface IVault.sol must be classified as an interface")
	}
}

// TestStripANSICodesAndQuotaExhausted vérifie le nettoyage des séquences ANSI de
// Foundry et la détection immédiate des HTTP 429 de quota compte/facturation épuisé.
func TestStripANSICodesAndQuotaExhausted(t *testing.T) {
	got := stripANSICodes("\x1b[31m[FAIL. Reason: assertion failed]\x1b[0m invariant_solvency()")
	if got != "[FAIL. Reason: assertion failed] invariant_solvency()" {
		t.Fatalf("unexpected ANSI-stripped output: %q", got)
	}
	billing429 := []byte(`{"error":{"code":429,"message":"You exceeded your current quota, please check your plan and billing details."}}`)
	if !isGeminiAccountQuotaExhausted(429, billing429) {
		t.Fatal("expected billing/quota 429 to be detected")
	}
	if isGeminiAccountQuotaExhausted(503, []byte("overloaded")) {
		t.Fatal("503 overload must remain retryable")
	}
}

// TestCompareSemver vérifie que la comparaison des versions solc est bien
// numérique sémantique ("0.8.28" > "0.8.9") et non lexicographique.
func TestCompareSemver(t *testing.T) {
	if compareSemver("0.8.28", "0.8.9") <= 0 {
		t.Fatal("expected 0.8.28 > 0.8.9")
	}
	if compareSemver("0.8.9", "0.8.28") >= 0 {
		t.Fatal("expected 0.8.9 < 0.8.28")
	}
	if compareSemver("0.8.24", "0.8.24") != 0 {
		t.Fatal("expected 0.8.24 == 0.8.24")
	}
	if got := semverMajorMinor("0.8.28"); got != "0.8" {
		t.Fatalf("expected major.minor '0.8', got %q", got)
	}
}
