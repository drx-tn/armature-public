// ==============================================================================
// ARMATURE V0.1 — PIPELINE D'AUDIT AUTOMATISÉ DE SMART CONTRACTS
// Fichier : armature-public/audit-worker/audit_runner.go
// ==============================================================================
// STANDARD DE DOCUMENTATION POUR UN NOVICE :
// Ce fichier est le « Worker d'Audit 4-vCPU » d'Armature V0.1. Il s'exécute
// gratuitement dans GitHub Actions (dépôt PUBLIC "armature-public"), en mode
// séquentiel (1 worker à la fois, "worker-1", timeout global 20 min < limite
// 25 min du runner) afin d'éviter les erreurs HTTP 429 de l'API Gemini. Il
// repose à 100 % sur la bibliothèque standard de Go (zéro dépendance externe).
//
// CYCLE DE VIE COMPLET D'UNE EXÉCUTION (DE BOUT EN BOUT) :
//   1. RÉCUPÉRATION DE LA CIBLE ("POST /api/batch/fetch", retry x3 + HMAC) :
//      Récupère la prochaine cible prioritaire, son implémentation proxy connue,
//      les 5 motifs Positive RAG et le modèle IA centralisé ("GEMINI_WORKER_MODEL").
//   2. ACQUISITION SÉCURISÉE DU CODE SOURCE SOLIDITY :
//      - GitHub : validation stricte "owner/repo", clonage sans hooks ni liens
//        symboliques (HTTPS uniquement), lecture de la vraie branche clonée
//        ("resolved_branch"), sous-modules HTTPS et "git diff" incrémental filtré
//        par pathspecs exacts (sans exclure à tort "contest/", "mathlib/", etc.).
//      - Etherscan V2 : téléchargement du code vérifié (Standard-JSON, JSON
//        multi-fichiers ou mono-contrat), résolution auto d'un proxy dès le 1er
//        scan ("resolved_implementation_addr") et génération de "remappings.txt"
//        pour les dépendances "@openzeppelin/", "@uniswap/", etc.
//   3. ANALYSE STATIQUE & FUZZING HORS-LIGNE ISOLÉS EN SANDBOX ("nobody") :
//      - "prepareWorkspaceForSandbox" prépare un dossier temporaire et un HOME
//        inscriptible pour l'utilisateur sans privilèges "SANDBOX_USER=nobody"
//        (empêche tout outil tiers de lire "/proc/$PPID/environ" ou "/proc/$PPID/mem").
//      - Semgrep : 22 règles DeFi (chemin absolu, filtrées par "scope_paths").
//      - Aderyn  : analyseur AST Rust (si présent sur le runner, résilient),
//                  signaux High/Low promus en Rang 0.
//      - Détection "solc" unique ("detectMatchingSolcVersion") : tri numérique
//        sémantique ("compareSemver"), lecture prioritaire de "foundry.toml",
//        compatibilité des pragmas ouverts ("^0.8.x" / ">=0.8.x") et installation
//        à la demande via "solc-select", partagée entre Slither et Foundry.
//      - Slither : fichier config temporaire vide ("{}"), variable "SOLC_VERSION"
//        partagée, mode "foundry" si "foundry.toml" existe ou mode "solc" ciblant
//        directement les fichiers ".sol" métier (bloque tout JS Hardhat/Truffle).
//      - Foundry : "forge test --offline --use <solc>" avec FOUNDRY_FFI=false,
//        FOUNDRY_FS_PERMISSIONS=[], NO_COLOR=1/CLICOLOR=0 et nettoyage ANSI
//        (bloque tout accès réseau/disque et garde des signaux compacts).
//   4. AUDIT COGNITIF MULTI-PASSES GEMINI 4 ("gemini-4-hydrogen", 1M tokens) :
//      - Collecte la documentation officielle ("README.md", "SCOPE.md",
//        "scope.txt", jusqu'à 24 000 caractères) ainsi que jusqu'à 280 000
//        caractères de Solidity in-scope (tri sur 3 rangs : modifiés/signalés >
//        contrats métier locaux > vraies interfaces vérifiées par contenu/@dépendances).
//      - Passe 1 (Cartographie Invariants & Cross-Contract) : activée sur les
//        cibles prioritaires (concours = 100, First-Mover = 98, commits/upgrades
//        = 95) ou avec diff Git ; extrait les invariants financiers, hypothèses
//        de confiance, règles Out-of-Scope et Known Issues du README.
//      - Passe 2 (Chasse aux failles critiques/élevées) : injecte les motifs
//        Positive RAG, les signaux Semgrep/Aderyn/Slither/Foundry, le README et
//        la carte d'invariants de la Passe 1 (thinkingLevel élevé à HIGH sur
//        les cibles prioritaires >= 95), avec schéma JSON natif, filtrage des
//        blocs "thought: true", repli HTTP 400, retries 5xx/RPM et arrêt
//        immédiat sur HTTP 429 de quota compte/facturation épuisé.
//      - Pour chaque faille détectée, extrait un extrait verbatim enrichi
//        ("extractSolidityCodeSnippet", jusqu'à 5,5 Ko : variables d'état +
//        modificateurs + corps complet de la fonction) afin que le Sidecar et
//        le générateur de PoC Foundry privé disposent de tout le contexte réel.
//   5. ENVOI DES RÉSULTATS AU VPS-1 ("POST /api/webhook", retry x3 + HMAC) :
//      Les logs publics GitHub Actions sont volontairement anonymisés par défaut
//      (ni nom de dépôt, ni adresse proxy, ni nombre de constats en clair).
// ==============================================================================

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

// ==============================================================================
// 1. CONSTANTES & CONFIGURATION DU WORKER
// ==============================================================================
const (
	defaultFallbackModel       = "gemini-4-hydrogen"
	defaultWorkerThinkingLevel = "MEDIUM"
	geminiMaxOutputTokens      = 16384  // Inclut les tokens de raisonnement interne + JSON final
	geminiPass1MaxOutputTokens = 4096   // Budget de sortie de la Passe 1 (carte d'invariants & flux cross-contract)
	maxSourceBudgetChars       = 280000 // Plafond global de code Solidity (~70k tokens sur fenêtre 1M)
	maxDocsBudgetChars         = 24000  // Plafond pour README.md / SCOPE.md / scope.txt (invariants & Known Issues)
	maxInvariantMapChars       = 10000  // Plafond pour la synthèse Passe 1 injectée en Passe 2
	maxPerFileBudgetChars      = 40000  // Plafond maximal par fichier lorsque plus de 4 contrats sont présents
	minPerFileBudgetChars      = 14000  // Plancher minimal par fichier pour préserver la logique métier
	maxDiffBudgetChars         = 45000  // Plafond pour le git diff incrémental
	maxStaticBudgetChars       = 18000  // Plafond pour les signaux Semgrep/Aderyn/Slither/Foundry
	maxCodeSnippetBytes        = 5500   // Plafond d'extrait Solidity enrichi (état + modificateurs + fonction)
	maxSnippetHeaderBytes      = 1800   // Part réservée à l'en-tête du contrat (variables d'état & modificateurs)
	multiPassPriorityThreshold = 95     // Seuil d'activation auto de l'audit Multi-Passes (concours 100, First-Mover 98, commits 95)
	maxWebhookErrorChars       = 2000   // Plafond UTF-8 sûr pour le champ error_message envoyé au VPS-1
	workerGlobalTimeout        = 20 * time.Minute
	httpTimeout                = 150 * time.Second
	zeroEVMAddress             = "0x0000000000000000000000000000000000000000"

	// Expression régulière transmise à Slither (--filter-paths) pour exclure
	// les bibliothèques tierces (lib/, @openzeppelin/, solmate...), tests,
	// mocks et scripts de déploiement.
	slitherFilterPathsRegex = `lib/|node_modules/|forge-std/|@openzeppelin/|openzeppelin-contracts/|solmate/|solady/|prb-math/|ds-test/|dependencies/|vendor/|test/|tests/|mock/|mocks/|script/|scripts/|audits/|\.t\.sol$|\.s\.sol$`
)

var (
	errGeminiQuotaExhausted = errors.New("quota de compte/facturation Gemini épuisé")
	foundrySolcConfigRegex  = regexp.MustCompile(`(?m)^\s*solc(?:_version)?\s*=\s*["'](0\.\d+\.\d+)["']`)
	pragmaSolcVersionRegex  = regexp.MustCompile(`pragma\s+solidity\s+([^;]*?)(0\.\d+\.\d+)`)
	installedSolcVerRegex   = regexp.MustCompile(`0\.\d+\.\d+`)
	ansiEscapeRegex         = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	solContractDeclRegex    = regexp.MustCompile(`(?m)^\s*(?:abstract\s+)?(?:contract|library)\s+[A-Za-z_][A-Za-z0-9_]*`)
	solInterfaceDeclRegex   = regexp.MustCompile(`(?m)^\s*interface\s+[A-Za-z_][A-Za-z0-9_]*`)
	// Pauses entre tentatives pour les requêtes Gemini (HTTP 429 & 5xx)
	workerRetryBackoffs = []time.Duration{15 * time.Second, 30 * time.Second}

	// Pauses entre tentatives pour les appels au VPS-1 (/api/batch/fetch & /api/webhook)
	// 1 tentative initiale + 2 retries (3s puis 6s) = 3 tentatives au total
	vpsPostRetryBackoffs = []time.Duration{3 * time.Second, 6 * time.Second}

	// Liste blanche stricte des variables d'environnement transmises aux outils
	// externes (git, semgrep, slither, forge). Aucun secret API ou webhook n'y
	// figure : un dépôt tiers malveillant ne peut pas lire nos clés.
	allowedChildEnvKeys = []string{
		"PATH",
		"HOME",
		"USER",
		"LOGNAME",
		"TMPDIR",
		"TEMP",
		"TMP",
		"LANG",
		"LC_ALL",
		"XDG_CACHE_HOME",
		"XDG_CONFIG_HOME",
		"XDG_DATA_HOME",
		"SSL_CERT_FILE",
		"SSL_CERT_DIR",
		"VIRTUAL_ENV",
	}

	// Pathspecs Git appliqués au diff incrémental : inclut uniquement les
	// contrats Solidity de production et exclut les répertoires exacts de tests,
	// mocks, scripts et bibliothèques (insensible à la casse), sans jamais
	// exclure par erreur des dossiers comme "contest/", "attest/", "latest/" ou "mathlib/".
	productionSolidityPathspecs = []string{
		"--",
		"*.sol",
		":(exclude,icase)*.t.sol",
		":(exclude,icase)*.s.sol",
		":(exclude,icase)test/*",
		":(exclude,icase)*/test/*",
		":(exclude,icase)tests/*",
		":(exclude,icase)*/tests/*",
		":(exclude,icase)mock/*",
		":(exclude,icase)*/mock/*",
		":(exclude,icase)mocks/*",
		":(exclude,icase)*/mocks/*",
		":(exclude,icase)script/*",
		":(exclude,icase)*/script/*",
		":(exclude,icase)scripts/*",
		":(exclude,icase)*/scripts/*",
		":(exclude,icase)lib/*",
		":(exclude,icase)*/lib/*",
		":(exclude,icase)node_modules/*",
		":(exclude,icase)*/node_modules/*",
		":(exclude,icase)forge-std/*",
		":(exclude,icase)*/forge-std/*",
		":(exclude,icase)audits/*",
		":(exclude,icase)*/audits/*",
		":(exclude,icase)vendor/*",
		":(exclude,icase)*/vendor/*",
		":(exclude,icase)dependencies/*",
		":(exclude,icase)*/dependencies/*",
		":(exclude,icase)@openzeppelin/*",
		":(exclude,icase)*/@openzeppelin/*",
		":(exclude,icase)openzeppelin-contracts/*",
		":(exclude,icase)*/openzeppelin-contracts/*",
		":(exclude,icase)solmate/*",
		":(exclude,icase)*/solmate/*",
		":(exclude,icase)solady/*",
		":(exclude,icase)*/solady/*",
		":(exclude,icase)prb-math/*",
		":(exclude,icase)*/prb-math/*",
		":(exclude,icase)ds-test/*",
		":(exclude,icase)*/ds-test/*",
	}

	// Motifs d'exclusion passés à Semgrep (--exclude) pour ignorer les
	// bibliothèques standard tierces et les tests.
	semgrepExcludePatterns = []string{
		"lib",
		"node_modules",
		"forge-std",
		"@openzeppelin",
		"openzeppelin-contracts",
		"solmate",
		"solady",
		"prb-math",
		"ds-test",
		"dependencies",
		"vendor",
		"test",
		"tests",
		"mock",
		"mocks",
		"script",
		"scripts",
		"audits",
		"*.t.sol",
		"*.s.sol",
	}
)

// WorkerConfig contient les réglages du worker 4-vCPU chargés depuis les
// variables d'environnement GitHub Actions (URL VPS-1, secrets HMAC/API,
// chemin absolu des règles Semgrep, utilisateur sandbox "nobody" et réflexion).
type WorkerConfig struct {
	VPSAPIURL        string
	WebhookSecret    string
	GeminiAPIKey     string
	EtherscanAPIKey  string
	BatchUID         string
	WorkerID         string
	MaxTargets       int
	SemgrepRulesPath string
	SandboxUser      string
	ThinkingLevel    string
	VerboseLogs      bool
}

// ==============================================================================
// 2. STRUCTURES JSON (CONTRAT D'API AVEC LE VPS-1 & BLOCS RÉPONSE GEMINI)
// ==============================================================================

// BatchFetchRequest est la requête signée HMAC-SHA256 envoyée au VPS-1 pour
// réclamer la prochaine cible prioritaire à auditer ("POST /api/batch/fetch").
type BatchFetchRequest struct {
	BatchUID   string `json:"batch_uid"`
	WorkerID   string `json:"worker_id"`
	MaxTargets int    `json:"max_targets"`
}

// BatchTargetItem décrit la cible attribuée au worker par l'Orchestrateur
// (dépôt GitHub ou contrat Etherscan V2, périmètre, catégorie et 5 motifs RAG).
type BatchTargetItem struct {
	TargetID               int64    `json:"target_id"`
	ProgramName            string   `json:"program_name"`
	Platform               string   `json:"platform"`
	OutOfScopeRules        string   `json:"out_of_scope_rules"`
	SourceType             string   `json:"source_type"`
	RepoFullName           string   `json:"repo_full_name"`
	DefaultBranch          string   `json:"default_branch"`
	ChainID                int      `json:"chain_id"`
	ContractAddress        string   `json:"contract_address"`
	LastImplementationAddr string   `json:"last_implementation_addr"`
	ProtocolCategory       string   `json:"protocol_category"`
	ScopePaths             []string `json:"scope_paths"`
	LastScannedCommit      string   `json:"last_scanned_commit"`
	PriorityScore          int      `json:"priority_score"`
	PositivePatterns       []string `json:"positive_patterns"`
}

// BatchFetchResponse est la réponse renvoyée par le VPS-1 contenant la cible
// verrouillée, l'état du quota quotidien Gemini et le modèle IA centralisé.
type BatchFetchResponse struct {
	Targets      []BatchTargetItem `json:"targets"`
	QuotaReached bool              `json:"quota_reached"`
	GeminiModel  string            `json:"gemini_model"`
}

// IncomingFinding décrit une vulnérabilité potentielle identifiée par le
// worker, enrichie de son extrait Solidity verbatim (état + modificateurs + fonction).
type IncomingFinding struct {
	Title             string  `json:"title"`
	Severity          string  `json:"severity"`
	Category          string  `json:"category"`
	SourceTool        string  `json:"source_tool"`
	PromptPass        string  `json:"prompt_pass"`
	FilePath          string  `json:"file_path"`
	FunctionName      string  `json:"function_name"`
	InvariantViolated string  `json:"invariant_violated"`
	RootCause         string  `json:"root_cause"`
	ImpactSummary     string  `json:"impact_summary"`
	RecommendedFix    string  `json:"recommended_fix"`
	CodeSnippet       string  `json:"code_snippet,omitempty"`
	NLDescription     string  `json:"nl_description"`
	ConfidenceScore   float64 `json:"confidence_score"`
}

// WebhookPayload regroupe le résultat complet d'un scan envoyé par le worker
// vers "POST /api/webhook" (statut, commit, branche résolue, proxy résolu, constats).
type WebhookPayload struct {
	BatchUID                   string            `json:"batch_uid"`
	TargetID                   int64             `json:"target_id"`
	Status                     string            `json:"status"`
	CommitSHA                  string            `json:"commit_sha"`
	ResolvedBranch             string            `json:"resolved_branch,omitempty"`
	ResolvedImplementationAddr string            `json:"resolved_implementation_addr,omitempty"`
	ErrorMessage               string            `json:"error_message"`
	QuotaExhausted             bool              `json:"quota_exhausted,omitempty"`
	GeminiCallsUsed            int               `json:"gemini_calls_used"`
	Findings                   []IncomingFinding `json:"findings"`
}

// geminiContentPart représente un bloc individuel de la réponse de l'API Gemini.
// Les modèles intégrant un raisonnement interne marquent leur réflexion avec
// "thought": true afin que le worker l'ignore lors du décodage JSON final.
type geminiContentPart struct {
	Text    string `json:"text"`
	Thought bool   `json:"thought"`
}

// ==============================================================================
// 3. UTF-8 SÛR, MASQUAGE DE SECRETS & CLIENT HTTP SIGNÉ HMAC-SHA256 (RETRY x3)
// ==============================================================================

// truncateUTF8Safe nettoie toute séquence UTF-8 invalide ainsi que les octets
// nuls "\x00" puis raccourcit la chaîne à au plus "maxBytes" octets sans
// jamais couper au milieu d'un caractère multi-octets (accents, symboles).
// Elle préserve l'indentation afin de pouvoir être utilisée sur du code Solidity.
func truncateUTF8Safe(s string, maxBytes int) string {
	clean := strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
	if maxBytes <= 0 {
		return ""
	}
	if len(clean) <= maxBytes {
		return clean
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(clean[cut]) {
		cut--
	}
	return clean[:cut]
}

// truncateStr tronque proprement une chaîne sur une frontière UTF-8 valide et
// ajoute "..." uniquement lorsqu'elle dépasse "maxBytes" octets.
func truncateStr(s string, maxBytes int) string {
	clean := strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
	if maxBytes <= 0 {
		return ""
	}
	if len(clean) <= maxBytes {
		return clean
	}
	return truncateUTF8Safe(clean, maxBytes) + "..."
}

// extractGeminiResponseText assemble le texte final renvoyé par Gemini en
// filtrant les blocs de raisonnement interne ("thought": true). Le booléen
// "hasNonThought" vaut false si Gemini n'a renvoyé que des blocs "thought".
func extractGeminiResponseText(parts []geminiContentPart) (text string, hasNonThought bool) {
	var outputParts []string
	var fallbackParts []string

	for _, p := range parts {
		txt := strings.TrimSpace(p.Text)
		if txt == "" {
			continue
		}
		fallbackParts = append(fallbackParts, txt)
		if !p.Thought {
			outputParts = append(outputParts, txt)
		}
	}

	if len(outputParts) > 0 {
		return strings.Join(outputParts, "\n"), true
	}
	return strings.Join(fallbackParts, "\n"), false
}

// redactSecretError remplace toute occurrence brute ou encodée URL d'une clé
// secrète par "[REDACTED]" dans un message d'erreur afin qu'aucune clé ne
// puisse jamais fuiter dans les logs publics GitHub Actions ou en base SQL.
func redactSecretError(err error, secret string) error {
	if err == nil || secret == "" {
		return err
	}
	msg := err.Error()
	redacted := strings.ReplaceAll(msg, secret, "[REDACTED]")
	if escaped := url.QueryEscape(secret); escaped != "" && escaped != secret {
		redacted = strings.ReplaceAll(redacted, escaped, "[REDACTED]")
	}
	if redacted == msg {
		return err
	}
	return errors.New(redacted)
}

// signedPostJSON envoie un corps JSON signé HMAC-SHA256 + horodatage UTC
// (protection anti-rejeu ±5 min) vers l'Orchestrateur du VPS-1.
// En cas d'erreur réseau transitoire ou de réponse serveur HTTP 5xx (ex.
// rechargement Caddy ou redémarrage systemd), effectue automatiquement jusqu'à
// 3 tentatives (pauses 3s puis 6s) en recalculant l'horodatage et la signature
// HMAC à chaque essai. Les erreurs client HTTP 4xx échouent immédiatement.
func signedPostJSON(ctx context.Context, client *http.Client, endpoint, secret string, payload any, out any) error {
	rawBody, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	var lastErr error
	for attempt := 0; attempt <= len(vpsPostRetryBackoffs); attempt++ {
		tsStr := strconv.FormatInt(time.Now().UTC().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(tsStr))
		mac.Write([]byte("."))
		mac.Write(rawBody)
		sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

		req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
		if errReq != nil {
			return errReq
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Armature-Timestamp", tsStr)
		req.Header.Set("X-Hub-Signature-256", sig)
		req.Header.Set("User-Agent", "Armature-V0.1-AuditWorker")

		resp, errDo := client.Do(req)
		if errDo != nil {
			lastErr = fmt.Errorf("VPS %s erreur réseau : %w", endpoint, errDo)
			if attempt < len(vpsPostRetryBackoffs) {
				wait := vpsPostRetryBackoffs[attempt]
				log.Printf("⏳ [VPS RETRY] %v — nouvelle tentative dans %v (%d/%d)...",
					lastErr, wait, attempt+1, len(vpsPostRetryBackoffs))
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(wait):
					continue
				}
			}
			return lastErr
		}

		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("VPS %s lecture réponse impossible : %w", endpoint, readErr)
			if attempt < len(vpsPostRetryBackoffs) {
				wait := vpsPostRetryBackoffs[attempt]
				log.Printf("⏳ [VPS RETRY] %v — nouvelle tentative dans %v (%d/%d)...",
					lastErr, wait, attempt+1, len(vpsPostRetryBackoffs))
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(wait):
					continue
				}
			}
			return lastErr
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil {
				return json.Unmarshal(respBytes, out)
			}
			return nil
		}

		lastErr = fmt.Errorf("VPS %s HTTP %d : %s", endpoint, resp.StatusCode, strings.TrimSpace(string(respBytes)))

		// Seules les erreurs serveur 5xx (et 429) justifient un retry automatique
		if (resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests) && attempt < len(vpsPostRetryBackoffs) {
			wait := vpsPostRetryBackoffs[attempt]
			log.Printf("⏳ [VPS HTTP %d] Nouvelle tentative vers %s dans %v (%d/%d)...",
				resp.StatusCode, endpoint, wait, attempt+1, len(vpsPostRetryBackoffs))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
				continue
			}
		}

		// Erreur client définitive (400/401/403/404) ou retries épuisés
		return lastErr
	}

	return lastErr
}

// ==============================================================================
// 4. ISOLATION SOUS-PROCESSUS, VALIDATION GIT & ACQUISITION (GITHUB / ETHERSCAN)
// ==============================================================================

// sanitizedChildEnv construit un tableau d'environnement minimal pour les
// sous-processus exécutés sur du code tiers non fiable. Aucun secret
// (GEMINI_API_KEY, WORKER_WEBHOOK_SECRET, ETHERSCAN_API_KEY, VPS_API_URL)
// n'est jamais exposé aux outils d'analyse.
func sanitizedChildEnv(extraEnv ...string) []string {
	envMap := make(map[string]string, len(allowedChildEnvKeys)+6+len(extraEnv))
	order := make([]string, 0, len(allowedChildEnvKeys)+6+len(extraEnv))
	setKV := func(k, v string) {
		if _, exists := envMap[k]; !exists {
			order = append(order, k)
		}
		envMap[k] = v
	}

	for _, key := range allowedChildEnvKeys {
		if val, ok := os.LookupEnv(key); ok && val != "" {
			setKV(key, val)
		}
	}
	setKV("GIT_TERMINAL_PROMPT", "0")
	setKV("FOUNDRY_FFI", "false")
	setKV("FOUNDRY_FS_PERMISSIONS", "[]")
	setKV("SEMGREP_SEND_METRICS", "off")
	setKV("PYTHONUTF8", "1")
	setKV("NO_COLOR", "1")
	setKV("CLICOLOR", "0")
	for _, kv := range extraEnv {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			setKV(kv[:idx], kv[idx+1:])
		}
	}

	env := make([]string, 0, len(order))
	for _, k := range order {
		env = append(env, k+"="+envMap[k])
	}
	return env
}

// buildUntrustedCommand construit un sous-processus isolé pour les outils
// exécutés sur des dépôts tiers non fiables (semgrep, slither, forge).
// Si "sandboxUser" (ex. "nobody") est configuré et disponible via sudo -n,
// le sous-processus tourne sous un UID distinct : il lui est impossible de
// lire "/proc/$PPID/environ" ou "/proc/$PPID/mem" du processus Go parent.
func buildUntrustedCommand(ctx context.Context, dir, sandboxUser, sandboxHome string, extraEnv []string, name string, args ...string) *exec.Cmd {
	mergedExtra := make([]string, 0, len(extraEnv)+4)
	mergedExtra = append(mergedExtra, extraEnv...)
	if sandboxUser != "" {
		if sandboxHome != "" {
			mergedExtra = append(mergedExtra,
				"HOME="+sandboxHome,
				"XDG_CACHE_HOME="+filepath.Join(sandboxHome, ".cache"),
				"XDG_CONFIG_HOME="+filepath.Join(sandboxHome, ".config"),
				"SEMGREP_SETTINGS_FILE="+filepath.Join(sandboxHome, "semgrep-settings.yml"),
			)
		} else {
			mergedExtra = append(mergedExtra,
				"XDG_CACHE_HOME=/tmp",
				"XDG_CONFIG_HOME=/tmp",
				"SEMGREP_SETTINGS_FILE=/tmp/armature-semgrep-settings.yml",
			)
		}
	}
	childEnv := sanitizedChildEnv(mergedExtra...)
	if sandboxUser != "" {
		if _, errSudo := exec.LookPath("sudo"); errSudo == nil {
			sudoArgs := make([]string, 0, len(childEnv)+len(args)+6)
			sudoArgs = append(sudoArgs, "-n", "-u", sandboxUser, "--", "env", "-i")
			sudoArgs = append(sudoArgs, childEnv...)
			sudoArgs = append(sudoArgs, name)
			sudoArgs = append(sudoArgs, args...)
			cmd := exec.CommandContext(ctx, "sudo", sudoArgs...)
			cmd.Dir = dir
			cmd.Env = childEnv
			return cmd
		}
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = childEnv
	return cmd
}

// prepareWorkspaceForSandbox rend le dossier temporaire lisible et inscriptible
// à sa racine (pour out/, cache/ de Foundry/Slither) par l'utilisateur sandbox
// (ex. "nobody"), et prépare un HOME temporaire inscriptible liant en lecture
// seule ".solc-select" et ".foundry" afin d'éviter tout "Permission denied".
func prepareWorkspaceForSandbox(workspace, sandboxUser string) (sandboxHome string, cleanup func()) {
	cleanup = func() {}
	if sandboxUser == "" {
		return "", cleanup
	}
	_ = filepath.WalkDir(workspace, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if path == workspace {
			return nil
		}
		if d.IsDir() {
			base := strings.ToLower(d.Name())
			if base == "out" || base == "cache" || base == "artifacts" || base == "broadcast" {
				_ = os.Chmod(path, 0o777)
			} else {
				_ = os.Chmod(path, 0o755)
			}
		} else {
			_ = os.Chmod(path, 0o644)
		}
		return nil
	})
	// Appliqué APRÈS WalkDir pour ne jamais être écrasé par 0o755
	_ = os.Chmod(workspace, 0o777)

	tmpHome, errHome := os.MkdirTemp("", "armature-sandbox-home-*")
	if errHome == nil {
		_ = os.Chmod(tmpHome, 0o777)
		_ = os.MkdirAll(filepath.Join(tmpHome, ".cache"), 0o777)
		_ = os.MkdirAll(filepath.Join(tmpHome, ".config"), 0o777)
		_ = os.Chmod(filepath.Join(tmpHome, ".cache"), 0o777)
		_ = os.Chmod(filepath.Join(tmpHome, ".config"), 0o777)
		if realHome := strings.TrimSpace(os.Getenv("HOME")); realHome != "" {
			for _, dotDir := range []string{".solc-select", ".foundry"} {
				src := filepath.Join(realHome, dotDir)
				if _, errStat := os.Stat(src); errStat == nil {
					_ = os.Symlink(src, filepath.Join(tmpHome, dotDir))
				}
			}
		}
		sandboxHome = tmpHome
		cleanup = func() { _ = os.RemoveAll(tmpHome) }
	}
	return sandboxHome, cleanup
}

// runCommandWithTimeout exécute une commande système dans un environnement
// purgé de tout secret en fusionnant stdout et stderr (pratique pour git/forge).
func runCommandWithTimeout(parent context.Context, dir string, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = sanitizedChildEnv()
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

// runUntrustedCommandWithTimeout exécute un outil tiers (ex. Foundry) sur du
// code non fiable sous l'utilisateur isolé "sandboxUser" ("nobody") dans un
// environnement purgé de tout secret, en fusionnant stdout et stderr sous timeout.
func runUntrustedCommandWithTimeout(parent context.Context, dir, sandboxUser, sandboxHome string, timeout time.Duration, extraEnv []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	cmd := buildUntrustedCommand(ctx, dir, sandboxUser, sandboxHome, extraEnv, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

// runGitCommandWithTimeout exécute "git" avec un durcissement complet contre
// les dépôts ou sous-modules malveillants :
//   - core.hooksPath=/dev/null : désactive tout hook Git local
//   - core.symlinks=false      : empêche la création de liens symboliques
//   - protocol.allow=never + protocol.https.allow=always : n'autorise que HTTPS
//     (bloque "file://", "ext::", "ssh://", etc. dans ".gitmodules")
func runGitCommandWithTimeout(parent context.Context, dir string, timeout time.Duration, args ...string) (string, error) {
	fullArgs := make([]string, 0, len(args)+8)
	fullArgs = append(fullArgs,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.symlinks=false",
		"-c", "protocol.allow=never",
		"-c", "protocol.https.allow=always",
	)
	fullArgs = append(fullArgs, args...)
	return runCommandWithTimeout(parent, dir, timeout, "git", fullArgs...)
}

// runUntrustedCommandSeparateOut isole strictement stdout/stderr, purge les
// secrets et bascule sous "sandboxUser" si configuré.
func runUntrustedCommandSeparateOut(parent context.Context, dir, sandboxUser, sandboxHome string, timeout time.Duration, extraEnv []string, name string, args ...string) (stdout, stderr string, err error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	cmd := buildUntrustedCommand(ctx, dir, sandboxUser, sandboxHome, extraEnv, name, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

// normalizeRelPath normalise un chemin relatif en slashs POSIX ("/") et en
// minuscules sans préfixe "./" afin de comparer de façon fiable les fichiers
// signalés par Git, Semgrep, Aderyn et Slither.
func normalizeRelPath(p string) string {
	cleaned := filepath.ToSlash(filepath.Clean(strings.TrimSpace(p)))
	cleaned = strings.TrimPrefix(cleaned, "./")
	return strings.ToLower(cleaned)
}

// isValidGitHubRepoFullName vérifie strictement qu'une chaîne correspond au
// format "owner/repo" sans préfixe "-", sans traversée ".." et sans espace.
// Protège "git clone" contre toute injection d'argument issue d'un flux externe.
func isValidGitHubRepoFullName(repoFullName string) bool {
	parts := strings.Split(strings.TrimSpace(repoFullName), "/")
	if len(parts) != 2 {
		return false
	}
	for _, seg := range parts {
		if seg == "" || len(seg) > 100 || strings.HasPrefix(seg, "-") || strings.HasPrefix(seg, ".") || strings.Contains(seg, "..") {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

// isValidGitBranchName vérifie qu'un nom de branche Git ne peut pas être
// interprété comme une option CLI (préfixe "-"), n'est pas "HEAD" (détaché)
// et ne contient ni espaces ni "..".
func isValidGitBranchName(branch string) bool {
	b := strings.TrimSpace(branch)
	if b == "" || b == "HEAD" || len(b) > 120 ||
		strings.HasPrefix(b, "-") || strings.HasPrefix(b, "/") ||
		strings.HasSuffix(b, "/") || strings.Contains(b, "..") ||
		strings.Contains(b, "//") {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '/'
		if !ok {
			return false
		}
	}
	return true
}

// isValidGitCommitSHA vérifie qu'une référence de commit est un condensat
// hexadécimal Git valide (7 à 40 caractères) avant tout passage à "git diff"
// ou "git fetch".
func isValidGitCommitSHA(sha string) bool {
	s := strings.TrimSpace(sha)
	if len(s) < 7 || len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

// sanitizeContractFilename nettoie un nom de contrat renvoyé par Etherscan afin
// qu'il ne puisse jamais contenir de séparateur de dossier ("/", "\") ou de
// séquence de traversée ("..") lors de l'écriture dans le dossier temporaire.
func sanitizeContractFilename(name string) string {
	base := filepath.Base(strings.ReplaceAll(strings.TrimSpace(name), "\\", "/"))
	var b strings.Builder
	for i := 0; i < len(base); i++ {
		c := base[i]
		isSafe := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-'
		if isSafe {
			b.WriteByte(c)
		}
	}
	clean := b.String()
	if clean == "" {
		return "Contract"
	}
	return clean
}

// isValidNonZeroEVMAddress vérifie qu'une chaîne correspond bien à une adresse
// EVM hexadécimale sur 20 octets (42 caractères commençant par "0x") distincte
// de l'adresse zéro.
func isValidNonZeroEVMAddress(addr string) bool {
	clean := strings.ToLower(strings.TrimSpace(addr))
	if len(clean) != 42 || !strings.HasPrefix(clean, "0x") || clean == zeroEVMAddress {
		return false
	}
	for i := 2; i < len(clean); i++ {
		c := clean[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return false
		}
	}
	return true
}

// isRegularFileConfinedInDir vérifie qu'un chemin pointe vers un fichier
// régulier (non lien symbolique) et que son chemin canonique résolu via
// "filepath.EvalSymlinks" reste strictement contenu dans "realBaseDir".
// Cette double barrière empêche toute exfiltration de fichiers système
// (ex. "/proc/self/environ") par lien symbolique dans un dépôt tiers.
func isRegularFileConfinedInDir(realBaseDir, fullPath string) bool {
	info, err := os.Lstat(fullPath)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	resolved, err := filepath.EvalSymlinks(fullPath)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(realBaseDir, resolved)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

// cloneGitHubTarget clone un dépôt GitHub de manière sécurisée (sans hooks,
// sans symlinks, HTTPS uniquement) et retourne :
//   - commitSHA      : condensat HEAD réellement audité
//   - resolvedBranch : vraie branche clonée (ex. "master", "main", "release/v2")
//     lue par "git rev-parse --abbrev-ref HEAD" afin de corriger automatiquement
//     "audit_targets.default_branch" sur le VPS-1
//   - gitDiff        : diff incrémental Solidity filtré par pathspecs exacts
//   - changedFiles   : liste normalisée des contrats .sol modifiés (Rang 0)
func cloneGitHubTarget(ctx context.Context, workspace string, t BatchTargetItem) (commitSHA, resolvedBranch, gitDiff string, changedFiles map[string]bool, err error) {
	changedFiles = make(map[string]bool)

	repoFull := strings.TrimSpace(t.RepoFullName)
	if !isValidGitHubRepoFullName(repoFull) {
		return "", "", "", changedFiles, fmt.Errorf("repo_full_name GitHub invalide : %q", repoFull)
	}

	branch := strings.TrimSpace(t.DefaultBranch)
	if branch != "" && !isValidGitBranchName(branch) {
		log.Printf("⚠️ [GIT] Nom de branche invalide pour cible #%d : clonage sur la branche par défaut distante.", t.TargetID)
		branch = ""
	}

	repoURL := fmt.Sprintf("https://github.com/%s.git", repoFull)
	cloneArgs := []string{"clone", "--depth", "25"}
	if branch != "" {
		cloneArgs = append(cloneArgs, "--branch", branch)
	}
	// Le séparateur "--" garantit qu'aucun argument positionnel n'est pris pour un flag
	cloneArgs = append(cloneArgs, "--", repoURL, workspace)

	if out, errClone := runGitCommandWithTimeout(ctx, "", 3*time.Minute, cloneArgs...); errClone != nil {
		// Repli sans --branch si la branche par défaut distante diffère (ex. "master")
		_ = os.RemoveAll(workspace)
		if out2, errRetry := runGitCommandWithTimeout(ctx, "", 3*time.Minute, "clone", "--depth", "25", "--", repoURL, workspace); errRetry != nil {
			return "", "", "", changedFiles, fmt.Errorf("git clone échoué : %v (%s | %s)", errRetry, truncateStr(out, 200), truncateStr(out2, 200))
		}
	}

	// Lecture de la vraie branche clonée pour synchroniser "default_branch" en base
	if branchOut, errBr := runGitCommandWithTimeout(ctx, workspace, 15*time.Second, "rev-parse", "--abbrev-ref", "HEAD"); errBr == nil {
		if candBranch := strings.TrimSpace(branchOut); isValidGitBranchName(candBranch) {
			resolvedBranch = candBranch
		}
	}

	// Initialisation non bloquante des sous-modules Git HTTPS (OpenZeppelin,
	// forge-std...) afin que Slither et Foundry puissent compiler "lib/".
	if _, errMod := os.Stat(filepath.Join(workspace, ".gitmodules")); errMod == nil {
		if _, errSub := runGitCommandWithTimeout(ctx, workspace, 60*time.Second,
			"submodule", "update", "--init", "--recursive", "--depth", "1"); errSub != nil {
			log.Printf("⚠️ [GIT] Sous-modules partiels ou ignorés (non bloquant).")
		}
	}

	shaOut, errSHA := runGitCommandWithTimeout(ctx, workspace, 15*time.Second, "rev-parse", "HEAD")
	if errSHA == nil {
		if cand := strings.TrimSpace(shaOut); isValidGitCommitSHA(cand) {
			commitSHA = cand
		}
	}

	// Si un commit précédent valide est connu et différent de HEAD, on extrait le
	// diff uniquement sur les fichiers .sol de production (exclusions exactes).
	prev := strings.TrimSpace(t.LastScannedCommit)
	if prev != "" && !isValidGitCommitSHA(prev) {
		log.Printf("⚠️ [GIT] last_scanned_commit invalide pour cible #%d : diff incrémental ignoré par sécurité.", t.TargetID)
		prev = ""
	}
	if prev != "" && commitSHA != "" && !strings.EqualFold(prev, commitSHA) {
		diffArgs := append([]string{"diff", "--unified=3", prev + "..HEAD"}, productionSolidityPathspecs...)
		diffOut, errDiff := runGitCommandWithTimeout(ctx, workspace, 20*time.Second, diffArgs...)

		if errDiff != nil {
			// Tentative 1 : récupération directe du commit précédent
			_, _ = runGitCommandWithTimeout(ctx, workspace, 45*time.Second, "fetch", "--depth", "1", "origin", prev)
			diffOut, errDiff = runGitCommandWithTimeout(ctx, workspace, 20*time.Second, diffArgs...)

			// Tentative 2 : approfondissement borné de l'historique (100 commits)
			if errDiff != nil {
				_, _ = runGitCommandWithTimeout(ctx, workspace, 60*time.Second, "fetch", "--deepen=100", "origin")
				diffOut, errDiff = runGitCommandWithTimeout(ctx, workspace, 20*time.Second, diffArgs...)
			}
		}

		if errDiff == nil && strings.TrimSpace(diffOut) != "" {
			gitDiff = truncateStr(diffOut, maxDiffBudgetChars)
			namesArgs := append([]string{"diff", "--name-only", prev + "..HEAD"}, productionSolidityPathspecs...)
			namesOut, errNames := runGitCommandWithTimeout(ctx, workspace, 15*time.Second, namesArgs...)
			if errNames == nil {
				for _, line := range strings.Split(namesOut, "\n") {
					if norm := normalizeRelPath(line); norm != "" && norm != "." && !isExcludedSolidityPath(norm) {
						changedFiles[norm] = true
					}
				}
			}
		}
	}

	return commitSHA, resolvedBranch, gitDiff, changedFiles, nil
}

// etherscanSourceEntry modélise un élément de la réponse JSON "getsourcecode"
// renvoyée par l'API Etherscan V2 (code source, nom du contrat et infos proxy).
type etherscanSourceEntry struct {
	SourceCode     string `json:"SourceCode"`
	ContractName   string `json:"ContractName"`
	Proxy          string `json:"Proxy"`
	Implementation string `json:"Implementation"`
}

// fetchEtherscanSourceCode interroge l'API Etherscan V2 "getsourcecode" pour
// une adresse et un chainID donnés.
//   - Le champ "result" est décodé via "json.RawMessage" pour diagnostiquer
//     clairement les réponses d'erreur texte ("Max rate limit reached", etc.).
//   - Toute erreur réseau est filtrée par "redactSecretError" afin que
//     "ETHERSCAN_API_KEY" n'apparaisse jamais dans les logs publics GitHub.
func fetchEtherscanSourceCode(ctx context.Context, client *http.Client, apiKey string, chainID int, address string) (etherscanSourceEntry, error) {
	if chainID <= 0 {
		chainID = 1
	}

	q := url.Values{}
	q.Set("chainid", strconv.Itoa(chainID))
	q.Set("module", "contract")
	q.Set("action", "getsourcecode")
	q.Set("address", address)
	q.Set("apikey", apiKey)

	reqURL := "https://api.etherscan.io/v2/api?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return etherscanSourceEntry{}, redactSecretError(err, apiKey)
	}
	req.Header.Set("User-Agent", "Armature-V0.1-AuditWorker")

	resp, err := client.Do(req)
	if err != nil {
		return etherscanSourceEntry{}, redactSecretError(err, apiKey)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		bodySnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		errHTTP := fmt.Errorf("Etherscan V2 HTTP %d pour %s : %s",
			resp.StatusCode, address, strings.TrimSpace(string(bodySnippet)))
		return etherscanSourceEntry{}, redactSecretError(errHTTP, apiKey)
	}

	var parsed struct {
		Status  string          `json:"status"`
		Message string          `json:"message"`
		Result  json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 15<<20)).Decode(&parsed); err != nil {
		return etherscanSourceEntry{}, fmt.Errorf("décodage réponse Etherscan V2 impossible : %w", err)
	}

	trimmedResult := bytes.TrimSpace(parsed.Result)
	if len(trimmedResult) == 0 {
		return etherscanSourceEntry{}, fmt.Errorf("réponse Etherscan V2 vide pour %s (chain %d)", address, chainID)
	}

	// En cas d'erreur API (rate-limit, clé invalide...), "result" est une chaîne JSON
	if trimmedResult[0] == '"' {
		var errText string
		_ = json.Unmarshal(trimmedResult, &errText)
		errAPI := fmt.Errorf("Etherscan V2 (%s, chain %d) : %s — %s",
			address, chainID, strings.TrimSpace(parsed.Message), strings.TrimSpace(errText))
		return etherscanSourceEntry{}, redactSecretError(errAPI, apiKey)
	}

	var entries []etherscanSourceEntry
	if err := json.Unmarshal(trimmedResult, &entries); err != nil {
		return etherscanSourceEntry{}, fmt.Errorf("décodage tableau result Etherscan V2 impossible : %w", err)
	}
	if len(entries) == 0 {
		return etherscanSourceEntry{}, fmt.Errorf("aucun résultat Etherscan V2 pour %s (chain %d)", address, chainID)
	}
	return entries[0], nil
}

// writeEtherscanSourcesMap écrit sur le disque les fichiers Solidity extraits
// d'une archive Standard-JSON d'Etherscan V2, en normalisant les séparateurs
// Windows ("\") vers POSIX ("/") et en vérifiant strictement le confinement
// dans "workspace" (protection anti-traversée "..").
func writeEtherscanSourcesMap(workspace string, sources map[string]struct {
	Content string `json:"content"`
}) int {
	cleanWorkspace := filepath.Clean(workspace)
	written := 0
	for relPath, entry := range sources {
		if strings.TrimSpace(entry.Content) == "" {
			continue
		}

		// Convertit les antislashs Windows ("\") en slashs POSIX ("/") afin
		// de reconstruire une arborescence valide sur les runners Linux et
		// d'empêcher tout contournement du filtre ".." via "..\".
		slashPath := strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/")
		if len(slashPath) >= 2 && slashPath[1] == ':' &&
			((slashPath[0] >= 'a' && slashPath[0] <= 'z') || (slashPath[0] >= 'A' && slashPath[0] <= 'Z')) {
			slashPath = slashPath[2:]
		}
		slashPath = strings.TrimLeft(slashPath, "/")
		if slashPath == "" {
			continue
		}

		safeRel := filepath.Clean(filepath.FromSlash(slashPath))
		if safeRel == "." || safeRel == ".." || filepath.IsAbs(safeRel) ||
			strings.HasPrefix(safeRel, ".."+string(filepath.Separator)) {
			continue
		}

		fullPath := filepath.Join(cleanWorkspace, safeRel)
		relCheck, errRel := filepath.Rel(cleanWorkspace, fullPath)
		if errRel != nil || relCheck == "." || relCheck == ".." ||
			strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
			continue
		}

		if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err == nil {
			if os.WriteFile(fullPath, []byte(entry.Content), 0o644) == nil {
				written++
			}
		}
	}
	return written
}

// fetchEtherscanTarget télécharge le code vérifié d'un contrat on-chain.
// Elle retourne également "resolvedImpl" (adresse EVM en minuscules) lorsqu'un
// proxy a été résolu automatiquement dès le 1er scan afin que le VPS-1 puisse
// l'enregistrer immédiatement dans "audit_targets.last_implementation_addr".
func fetchEtherscanTarget(ctx context.Context, client *http.Client, workspace, apiKey string, t BatchTargetItem) (snapshotID, resolvedImpl string, err error) {
	if apiKey == "" {
		return "", "", errors.New("ETHERSCAN_API_KEY absente pour une cible on-chain")
	}

	// Priorité à l'adresse d'implémentation EIP-1967 si le Veilleur a détecté un proxy
	targetAddr := strings.TrimSpace(t.ContractAddress)
	hasKnownImpl := strings.TrimSpace(t.LastImplementationAddr) != ""
	if hasKnownImpl {
		targetAddr = strings.TrimSpace(t.LastImplementationAddr)
	}

	entry, err := fetchEtherscanSourceCode(ctx, client, apiKey, t.ChainID, targetAddr)
	if err != nil {
		return "", "", err
	}

	// Résolution automatique du proxy dès le 1er scan : si LastImplementationAddr
	// n'était pas encore renseigné mais qu'Etherscan indique Proxy=="1" avec une
	// adresse d'implémentation valide, on suit ce contrat métier (1 saut max) et
	// on remonte son adresse dans "resolvedImpl" pour éviter un double scan.
	implAddr := strings.TrimSpace(entry.Implementation)
	if !hasKnownImpl && strings.TrimSpace(entry.Proxy) == "1" &&
		isValidNonZeroEVMAddress(implAddr) && !strings.EqualFold(implAddr, targetAddr) {
		implEntry, errImpl := fetchEtherscanSourceCode(ctx, client, apiKey, t.ChainID, implAddr)
		if errImpl == nil && strings.TrimSpace(implEntry.SourceCode) != "" {
			entry = implEntry
			targetAddr = implAddr
			resolvedImpl = strings.ToLower(implAddr)
		}
	}

	srcRaw := strings.TrimSpace(entry.SourceCode)
	if srcRaw == "" {
		return "", "", fmt.Errorf("code source non vérifié sur Etherscan V2 pour %s (chain %d)", targetAddr, t.ChainID)
	}

	safeContractName := sanitizeContractFilename(entry.ContractName)
	written := 0

	// Format 1 : Standard-JSON multi-fichiers d'Etherscan ("{{...}}")
	if strings.HasPrefix(srcRaw, "{{") && strings.HasSuffix(srcRaw, "}}") {
		inner := srcRaw[1 : len(srcRaw)-1]
		var stdJSON struct {
			Sources map[string]struct {
				Content string `json:"content"`
			} `json:"sources"`
		}
		if json.Unmarshal([]byte(inner), &stdJSON) == nil && len(stdJSON.Sources) > 0 {
			written = writeEtherscanSourcesMap(workspace, stdJSON.Sources)
		}
	}

	// Format 2 : JSON multi-fichiers à simple accolade ('{"Contract.sol":{"content":"..."}}')
	if written == 0 && strings.HasPrefix(srcRaw, "{") && strings.HasSuffix(srcRaw, "}") {
		var simpleJSON map[string]struct {
			Content string `json:"content"`
		}
		if json.Unmarshal([]byte(srcRaw), &simpleJSON) == nil && len(simpleJSON) > 0 {
			written = writeEtherscanSourcesMap(workspace, simpleJSON)
		}
	}

	// Format 3 (repli) : fichier Solidity unique avec nom de fichier assaini
	if written == 0 {
		outFile := filepath.Join(workspace, safeContractName+".sol")
		if err := os.WriteFile(outFile, []byte(srcRaw), 0o644); err != nil {
			return "", "", err
		}
	}

	if written > 0 {
		generateEtherscanRemappings(workspace)
	}

	addrPrefix := targetAddr
	if len(addrPrefix) > 10 {
		addrPrefix = addrPrefix[:10]
	}
	sum := sha256.Sum256([]byte(srcRaw))
	snapshotID = fmt.Sprintf("onchain-%s-%s", addrPrefix, hex.EncodeToString(sum[:6]))
	return snapshotID, resolvedImpl, nil
}

// ==============================================================================
// 5. ANALYSES STATIQUES / FOUNDRY & COLLECTE SÉCURISÉE DES FICHIERS SOLIDITY
// ==============================================================================

// isExcludedSolidityPath retourne true pour tout fichier qui ne doit pas être
// audité comme contrat métier de production (fichiers non-.sol, tests *.t.sol,
// scripts *.s.sol, mocks et bibliothèques standard OpenZeppelin/Solmate/Solady).
func isExcludedSolidityPath(relPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(strings.TrimSpace(relPath)))
	lower = strings.TrimPrefix(lower, "./")
	if !strings.HasSuffix(lower, ".sol") {
		return true
	}
	if strings.HasSuffix(lower, ".t.sol") || strings.HasSuffix(lower, ".s.sol") {
		return true
	}
	// Exclut les tests, mocks, scripts, audits ainsi que les bibliothèques
	// standard tierces (y compris au format Standard-JSON Etherscan "@openzeppelin/").
	excludedParts := []string{
		"/test/", "/tests/", "/mock/", "/mocks/", "/script/", "/scripts/",
		"/node_modules/", "/lib/", "/forge-std/", "/audits/",
		"/@openzeppelin/", "/openzeppelin-contracts/", "/solmate/", "/solady/",
		"/prb-math/", "/ds-test/", "/dependencies/", "/vendor/",
	}
	padded := "/" + strings.TrimLeft(lower, "/")
	for _, part := range excludedParts {
		if strings.Contains(padded, part) {
			return true
		}
	}
	return false
}

// isInterfaceSolidityFile identifie les fichiers d'interfaces Solidity afin de
// les reléguer en Rang 2 derrière les contrats métier.
//   - Tout fichier situé sous "/interface/" ou "/interfaces/" est classé interface.
//   - Pour un fichier nommé "I[A-Z]*.sol" hors dossier d'interfaces, on inspecte
//     les 4 premiers Ko du contenu réel (confiné dans "workspace") : s'il déclare
//     un "contract" ou une "library" (ex. "IDOFactory.sol", "IUSDVault.sol"), il
//     reste en Rang 1 ; il n'est classé interface que s'il déclare uniquement
//     "interface ".
func isInterfaceSolidityFile(workspace, relPath string) bool {
	slash := filepath.ToSlash(relPath)
	lower := "/" + strings.ToLower(slash)
	if strings.Contains(lower, "/interfaces/") || strings.Contains(lower, "/interface/") {
		return true
	}
	base := filepath.Base(slash)
	if !(len(base) >= 6 && base[0] == 'I' && base[1] >= 'A' && base[1] <= 'Z') {
		return false
	}
	if strings.TrimSpace(workspace) == "" {
		return false
	}
	realWorkspace, errReal := filepath.EvalSymlinks(workspace)
	if errReal != nil {
		realWorkspace = filepath.Clean(workspace)
	}
	fullPath := filepath.Join(workspace, filepath.FromSlash(strings.TrimPrefix(slash, "./")))
	if !isRegularFileConfinedInDir(realWorkspace, fullPath) {
		return false
	}
	f, errOpen := os.Open(fullPath)
	if errOpen != nil {
		return false
	}
	headBytes, errRead := io.ReadAll(io.LimitReader(f, 4096))
	_ = f.Close()
	if errRead != nil {
		return false
	}
	if solContractDeclRegex.Match(headBytes) {
		return false
	}
	return solInterfaceDeclRegex.Match(headBytes)
}

// isScopedExternalPackagePath détecte les dépendances externes préfixées par "@"
// dans les archives Standard-JSON Etherscan (ex. "@uniswap/", "@chainlink/")
// afin de les reléguer en Rang 2 derrière les contrats locaux du protocole
// (le caractère ASCII "@" trierait sinon avant "contracts/" et "src/").
func isScopedExternalPackagePath(relPath string) bool {
	slash := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relPath)), "./")
	return strings.HasPrefix(slash, "@")
}

// matchesScopePaths vérifie qu'un chemin relatif appartient bien au périmètre
// officiel ("scope_paths") défini par le programme de bug bounty, par égalité
// exacte, préfixe de dossier ou suffixe de fichier (sans jamais confondre des
// sous-chaînes comme "core" dans "encore/Foo.sol").
func matchesScopePaths(relPath string, scopePaths []string) bool {
	if len(scopePaths) == 0 {
		return true
	}
	norm := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(relPath)), "./"))
	for _, sp := range scopePaths {
		clean := strings.ToLower(strings.Trim(filepath.ToSlash(strings.TrimSpace(sp)), "/"))
		if clean == "" {
			continue
		}
		if norm == clean || strings.HasPrefix(norm, clean+"/") || strings.HasSuffix(norm, "/"+clean) {
			return true
		}
	}
	return false
}

// generateEtherscanRemappings crée un "remappings.txt" minimal pour les
// archives Standard-JSON Etherscan contenant des dépendances "@scope/" afin
// que "solc" et "slither" puissent résoudre les imports sans échec silencieux.
func generateEtherscanRemappings(workspace string) {
	remapPath := filepath.Join(workspace, "remappings.txt")
	if _, err := os.Stat(remapPath); err == nil {
		return
	}
	entries, err := os.ReadDir(workspace)
	if err != nil {
		return
	}
	var lines []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "@") {
			lines = append(lines, fmt.Sprintf("%s/=%s/", e.Name(), e.Name()))
		}
	}
	if len(lines) > 0 {
		_ = os.WriteFile(remapPath, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	}
}

// compareSemver compare numériquement deux versions Solidity "X.Y.Z" (ex.
// "0.8.28" > "0.8.9", contrairement au tri lexicographique de chaînes).
// Retourne -1 si a < b, 0 si a == b, +1 si a > b.
func compareSemver(a, b string) int {
	pa := strings.Split(strings.TrimSpace(a), ".")
	pb := strings.Split(strings.TrimSpace(b), ".")
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		var va, vb int
		if i < len(pa) {
			va, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			vb, _ = strconv.Atoi(pb[i])
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

// semverMajorMinor retourne le préfixe "X.Y" d'une version "X.Y.Z" (ex. "0.8").
func semverMajorMinor(v string) string {
	parts := strings.Split(strings.TrimSpace(v), ".")
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return ""
}

// detectMatchingSolcVersion détecte la version Solidity dominante du workspace
// (priorité à "foundry.toml", sinon pragmas des contrats métier) et la résout
// via un tri numérique sémantique :
//   - Si la version exacte est déjà installée dans solc-select -> utilisée telle quelle.
//   - Si le pragma est ouvert ("^0.8.x" ou ">=0.8.x") -> sélectionne le solc 0.8.x
//     installé le plus récent >= version demandée (zéro téléchargement).
//   - Si le projet épingle une version exacte absente (ex. 0.8.22, 0.8.27, 0.8.29) ->
//     tente une installation à la demande via "solc-select install" + chmod a+rX
//     pour que l'utilisateur sandbox "nobody" puisse exécuter le binaire.
func detectMatchingSolcVersion(ctx context.Context, workspace string) string {
	if _, err := exec.LookPath("solc-select"); err != nil {
		return ""
	}
	outVers, err := runCommandWithTimeout(ctx, "", 15*time.Second, "solc-select", "versions")
	if err != nil {
		return ""
	}
	installed := make(map[string]bool)
	var installedList []string
	for _, m := range installedSolcVerRegex.FindAllString(outVers, -1) {
		if !installed[m] {
			installed[m] = true
			installedList = append(installedList, m)
		}
	}
	if len(installed) == 0 {
		return ""
	}
	sort.Slice(installedList, func(i, j int) bool {
		return compareSemver(installedList[i], installedList[j]) > 0
	})

	tryInstallOnDemand := func(ver string) bool {
		if !installedSolcVerRegex.MatchString(ver) {
			return false
		}
		if _, errInst := runCommandWithTimeout(ctx, "", 60*time.Second, "solc-select", "install", ver); errInst != nil {
			return false
		}
		if realHome := strings.TrimSpace(os.Getenv("HOME")); realHome != "" {
			_, _ = runCommandWithTimeout(ctx, "", 15*time.Second, "chmod", "-R", "a+rX", filepath.Join(realHome, ".solc-select"))
		}
		installed[ver] = true
		return true
	}

	realWorkspace, errReal := filepath.EvalSymlinks(workspace)
	if errReal != nil {
		realWorkspace = filepath.Clean(workspace)
	}

	// 1. Priorité à une version explicitement épinglée dans foundry.toml
	tomlPath := filepath.Join(workspace, "foundry.toml")
	if isRegularFileConfinedInDir(realWorkspace, tomlPath) {
		if tomlBytes, errToml := os.ReadFile(tomlPath); errToml == nil {
			if m := foundrySolcConfigRegex.FindSubmatch(tomlBytes); len(m) == 2 {
				pinned := string(m[1])
				if installed[pinned] || tryInstallOnDemand(pinned) {
					return pinned
				}
			}
		}
	}

	// 2. Analyse des pragmas Solidity sur les contrats métier (jusqu'à 40 fichiers)
	counts := make(map[string]int)
	rangeCompat := make(map[string]bool)
	scanned := 0
	_ = filepath.WalkDir(workspace, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.Type()&os.ModeSymlink != 0 || d.IsDir() || scanned >= 40 {
			return nil
		}
		rel, errRel := filepath.Rel(workspace, path)
		if errRel != nil || isExcludedSolidityPath(rel) || !isRegularFileConfinedInDir(realWorkspace, path) {
			return nil
		}
		data, errRead := os.ReadFile(path)
		if errRead != nil {
			return nil
		}
		scanned++
		head := string(data)
		if len(head) > 1500 {
			head = head[:1500]
		}
		if match := pragmaSolcVersionRegex.FindStringSubmatch(head); len(match) == 3 {
			prefixOp := strings.TrimSpace(match[1])
			ver := match[2]
			counts[ver]++
			if strings.Contains(prefixOp, "^") || strings.Contains(prefixOp, ">=") || strings.Contains(prefixOp, ">") {
				rangeCompat[ver] = true
			}
		}
		return nil
	})

	// Sélectionne la version dominante (tri numérique sémantique en cas d'égalité)
	dominantVer := ""
	dominantCount := 0
	for ver, cnt := range counts {
		if cnt > dominantCount || (cnt == dominantCount && compareSemver(ver, dominantVer) > 0) {
			dominantVer = ver
			dominantCount = cnt
		}
	}
	if dominantVer == "" {
		return installedList[0]
	}
	if installed[dominantVer] {
		return dominantVer
	}

	// Si le pragma est ouvert (^0.8.x ou >=0.8.x), choisit le solc installé le plus
	// récent de la même série X.Y >= dominantVer (sans rien télécharger).
	if rangeCompat[dominantVer] {
		wantSeries := semverMajorMinor(dominantVer)
		for _, cand := range installedList {
			if semverMajorMinor(cand) == wantSeries && compareSemver(cand, dominantVer) >= 0 {
				return cand
			}
		}
	}

	// Version exacte absente (ex. 0.8.22, 0.8.27, 0.8.29) : installation à la demande
	if tryInstallOnDemand(dominantVer) {
		return dominantVer
	}

	// Repli final : meilleure version déjà installée de la même série X.Y
	wantSeries := semverMajorMinor(dominantVer)
	for _, cand := range installedList {
		if semverMajorMinor(cand) == wantSeries {
			return cand
		}
	}
	return installedList[0]
}

// collectProtocolDocsContext lit de manière confinée (sans lien symbolique)
// les fichiers de documentation racine du protocole ("README.md", "SCOPE.md",
// "scope.txt", "audit-scope.md", "SECURITY.md") afin que Gemini connaisse les
// invariants officiels, le périmètre exact et les « Known Issues » à ignorer.
func collectProtocolDocsContext(workspace string) string {
	realWorkspace, errReal := filepath.EvalSymlinks(workspace)
	if errReal != nil {
		realWorkspace = filepath.Clean(workspace)
	}

	candidates := []string{
		"README.md",
		"readme.md",
		"SCOPE.md",
		"scope.md",
		"scope.txt",
		"audit-scope.md",
		"SECURITY.md",
	}

	seenCanonical := make(map[string]bool, len(candidates))
	var sb strings.Builder
	for _, name := range candidates {
		if sb.Len() >= maxDocsBudgetChars {
			break
		}
		fullPath := filepath.Join(workspace, name)
		if !isRegularFileConfinedInDir(realWorkspace, fullPath) {
			continue
		}
		resolved, errEval := filepath.EvalSymlinks(fullPath)
		if errEval != nil {
			continue
		}
		canonKey := strings.ToLower(resolved)
		if seenCanonical[canonKey] {
			continue
		}
		seenCanonical[canonKey] = true

		data, errRead := os.ReadFile(fullPath)
		if errRead != nil {
			continue
		}
		text := strings.TrimSpace(strings.ReplaceAll(strings.ToValidUTF8(string(data), ""), "\x00", ""))
		if text == "" {
			continue
		}
		remaining := maxDocsBudgetChars - sb.Len()
		if remaining <= 64 {
			break
		}
		if len(text) > remaining-64 {
			text = truncateUTF8Safe(text, remaining-64) + "\n// [DOC TRUNCATED]"
		}
		sb.WriteString("\n// ===== DOC: " + name + " =====\n")
		sb.WriteString(text)
		sb.WriteString("\n")
	}
	return strings.TrimSpace(sb.String())
}

// extractSolidityCodeSnippet extrait un extrait verbatim enrichi (jusqu'à 5,5 Ko)
// depuis "workspace" :
//  1. L'en-tête du contrat, ses variables d'état et ses modificateurs clés
//     (jusqu'à 1,8 Ko) pour que le Sidecar et le générateur de PoC Foundry
//     comprennent l'héritage, les rôles et les gardes ("nonReentrant", "onlyOwner").
//  2. Le corps complet de la fonction incriminée (~65 lignes) avec numéros de ligne.
func extractSolidityCodeSnippet(workspace, filePath, funcName string) string {
	cleanRel := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(filePath)), "./")
	if cleanRel == "" || strings.Contains(cleanRel, "..") {
		return ""
	}
	realWorkspace, errReal := filepath.EvalSymlinks(workspace)
	if errReal != nil {
		realWorkspace = filepath.Clean(workspace)
	}

	fullPath := filepath.Join(workspace, filepath.FromSlash(cleanRel))
	if !isRegularFileConfinedInDir(realWorkspace, fullPath) {
		return ""
	}
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return ""
	}

	lines := strings.Split(strings.ReplaceAll(strings.ToValidUTF8(string(data), ""), "\x00", ""), "\n")
	if len(lines) == 0 {
		return ""
	}

	startIdx := 0
	cleanFunc := strings.TrimSpace(funcName)
	if idx := strings.IndexByte(cleanFunc, '('); idx != -1 {
		cleanFunc = strings.TrimSpace(cleanFunc[:idx])
	}
	if cleanFunc != "" {
		lowerFunc := strings.ToLower(cleanFunc)
		for i, ln := range lines {
			l := strings.ToLower(ln)
			if strings.Contains(l, "function "+lowerFunc) ||
				strings.Contains(l, "modifier "+lowerFunc) ||
				(lowerFunc == "constructor" && strings.Contains(l, "constructor(")) ||
				(lowerFunc == "receive" && strings.Contains(l, "receive(")) ||
				(lowerFunc == "fallback" && strings.Contains(l, "fallback(")) {
				startIdx = i - 4
				if startIdx < 0 {
					startIdx = 0
				}
				break
			}
		}
	}

	var b strings.Builder

	// 1. Collecte de l'en-tête du contrat (déclaration, variables d'état et modificateurs)
	if startIdx > 0 {
		var hdr strings.Builder
		inModifier := false
		modifierLines := 0
		for i := 0; i < startIdx && hdr.Len() < maxSnippetHeaderBytes; i++ {
			trimmed := strings.TrimSpace(lines[i])
			if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "/*") {
				continue
			}
			lower := strings.ToLower(trimmed)
			if strings.HasPrefix(lower, "modifier ") {
				inModifier = true
				modifierLines = 0
			}
			isNonStateDecl := strings.HasPrefix(lower, "function ") ||
				strings.HasPrefix(lower, "event ") ||
				strings.HasPrefix(lower, "error ") ||
				strings.HasPrefix(lower, "constructor") ||
				strings.HasPrefix(lower, "receive(") ||
				strings.HasPrefix(lower, "fallback(")
			isInteresting := inModifier ||
				strings.Contains(lower, "contract ") ||
				strings.Contains(lower, "library ") ||
				strings.HasPrefix(lower, "pragma ") ||
				strings.HasPrefix(lower, "using ") ||
				(!isNonStateDecl && (strings.HasPrefix(lower, "mapping(") ||
					strings.HasPrefix(lower, "struct ") ||
					strings.Contains(lower, " immutable ") ||
					strings.Contains(lower, " constant ") ||
					strings.Contains(lower, " public ") ||
					strings.Contains(lower, " internal ") ||
					strings.Contains(lower, " private ")))

			if isInteresting {
				lineStr := fmt.Sprintf("%d | %s\n", i+1, lines[i])
				if hdr.Len()+len(lineStr) > maxSnippetHeaderBytes {
					break
				}
				hdr.WriteString(lineStr)
				if inModifier {
					modifierLines++
					if strings.Contains(trimmed, "}") || modifierLines >= 10 {
						inModifier = false
					}
				}
			}
		}
		if hdr.Len() > 0 {
			b.WriteString("// [Contract State & Modifiers]\n")
			b.WriteString(hdr.String())
			b.WriteString("// [Target Function]\n")
		}
	}

	// 2. Corps de la fonction ciblée (jusqu'à 65 lignes, dans le plafond 5,5 Ko)
	endIdx := startIdx + 65
	if endIdx > len(lines) {
		endIdx = len(lines)
	}
	for i := startIdx; i < endIdx; i++ {
		lineStr := fmt.Sprintf("%d | %s\n", i+1, lines[i])
		if b.Len()+len(lineStr) > maxCodeSnippetBytes {
			break
		}
		b.WriteString(lineStr)
	}
	return strings.TrimRight(b.String(), "\n")
}

// collectSolidityContext rassemble le code Solidity in-scope dans un budget
// global de 280 000 caractères avec :
//   - Confinement anti-symlink strict : ignore tout lien symbolique
//     ("os.ModeSymlink") et vérifie via "filepath.EvalSymlinks" que chaque
//     fichier lu reste strictement dans le dossier canonique "workspace".
//   - Repli automatique : si scope_paths ne matche aucun fichier (dossier
//     renommé ou déplacé dans le dépôt), collecte tous les .sol de production.
//   - Tri sur 3 rangs :
//   - Rang 0 : fichiers modifiés dans git diff ou signalés Semgrep/Slither
//   - Rang 1 : contrats métier locaux du protocole ("src/", "contracts/"...)
//   - Rang 2 : interfaces ("I*.sol") et dépendances externes "@..."
//   - Plafond dynamique par fichier dès qu'il y a plus de 4 contrats +
//     troncature UTF-8 sûre ("truncateUTF8Safe") préservant les commentaires Unicode.
func collectSolidityContext(workspace string, scopePaths []string, priorityFiles map[string]bool) (bundle string, fileCount int) {
	realWorkspace, errReal := filepath.EvalSymlinks(workspace)
	if errReal != nil {
		realWorkspace = filepath.Clean(workspace)
	}

	type candidateFile struct {
		rel  string
		tier int // 0 = modifié/signalé, 1 = contrat métier local, 2 = interface ou dépendance @...
	}

	gather := func(applyScope bool) []candidateFile {
		var list []candidateFile
		_ = filepath.WalkDir(workspace, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			// Rejette explicitement tout lien symbolique (fichier ou dossier)
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			rel, errRel := filepath.Rel(workspace, path)
			if errRel != nil {
				return nil
			}
			if isExcludedSolidityPath(rel) {
				return nil
			}
			if applyScope && !matchesScopePaths(rel, scopePaths) {
				return nil
			}
			// Double vérification de confinement canonique avant sélection
			if !isRegularFileConfinedInDir(realWorkspace, path) {
				log.Printf("⚠️ [SÉCURITÉ] Fichier hors confinement workspace ou lien symbolique ignoré.")
				return nil
			}

			norm := normalizeRelPath(rel)
			tier := 1
			if priorityFiles[norm] {
				tier = 0
			} else if isInterfaceSolidityFile(workspace, rel) || isScopedExternalPackagePath(rel) {
				tier = 2
			}
			list = append(list, candidateFile{rel: rel, tier: tier})
			return nil
		})
		return list
	}

	candidates := gather(len(scopePaths) > 0)
	if len(candidates) == 0 && len(scopePaths) > 0 {
		log.Printf("⚠️ [SCOPE] Aucun fichier .sol ne correspond à scope_paths : repli automatique sur tous les contrats de production.")
		candidates = gather(false)
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].tier != candidates[j].tier {
			return candidates[i].tier < candidates[j].tier
		}
		return candidates[i].rel < candidates[j].rel
	})

	// Calcul du plafond dynamique par fichier lorsqu'il y a plus de 4 contrats
	defaultPerFileCap := maxSourceBudgetChars
	if len(candidates) > 4 {
		dynamicCap := maxSourceBudgetChars / len(candidates)
		if dynamicCap > maxPerFileBudgetChars {
			defaultPerFileCap = maxPerFileBudgetChars
		} else if dynamicCap < minPerFileBudgetChars {
			defaultPerFileCap = minPerFileBudgetChars
		} else {
			defaultPerFileCap = dynamicCap
		}
	}

	var sb strings.Builder
	for _, c := range candidates {
		if sb.Len() >= maxSourceBudgetChars {
			break
		}
		fullPath := filepath.Join(workspace, c.rel)
		if !isRegularFileConfinedInDir(realWorkspace, fullPath) {
			continue
		}
		content, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}

		// Les fichiers de Rang 0 (modifiés ou signalés) bénéficient jusqu'à
		// maxPerFileBudgetChars (40 000 caractères) même sur un gros dépôt.
		fileCap := defaultPerFileCap
		if c.tier == 0 && len(candidates) > 4 && fileCap < maxPerFileBudgetChars {
			fileCap = maxPerFileBudgetChars
		}

		remaining := maxSourceBudgetChars - sb.Len()
		allowed := remaining
		if fileCap < allowed {
			allowed = fileCap
		}

		// Nettoyage UTF-8 et troncature sur frontière de rune valide
		chunk := strings.ReplaceAll(strings.ToValidUTF8(string(content), ""), "\x00", "")
		if len(chunk) > allowed {
			chunk = truncateUTF8Safe(chunk, allowed) + "\n// [TRUNCATED]"
		}
		sb.WriteString("\n// ===== FILE: " + filepath.ToSlash(c.rel) + " =====\n")
		sb.WriteString(chunk)
		sb.WriteString("\n")
		fileCount++
	}
	return sb.String(), fileCount
}

// selectSolcEntrypointFiles sélectionne jusqu'à "maxFiles" contrats Solidity
// métier (hors interfaces et dépendances "@...") pour "slither <file.sol>
// --compile-force-framework solc" lorsque le dépôt n'est pas un projet Foundry
// (crytic-compile en mode solc exige un fichier .sol, pas un répertoire ".").
func selectSolcEntrypointFiles(workspace string, scopePaths []string, maxFiles int) []string {
	if maxFiles <= 0 {
		return nil
	}
	realWorkspace, errReal := filepath.EvalSymlinks(workspace)
	if errReal != nil {
		realWorkspace = filepath.Clean(workspace)
	}

	type solCandidate struct {
		rel  string
		size int64
	}
	gather := func(applyScope bool) []solCandidate {
		var list []solCandidate
		_ = filepath.WalkDir(workspace, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.Type()&os.ModeSymlink != 0 || d.IsDir() {
				return nil
			}
			rel, errRel := filepath.Rel(workspace, path)
			if errRel != nil || isExcludedSolidityPath(rel) || isInterfaceSolidityFile(workspace, rel) || isScopedExternalPackagePath(rel) {
				return nil
			}
			if applyScope && !matchesScopePaths(rel, scopePaths) {
				return nil
			}
			if !isRegularFileConfinedInDir(realWorkspace, path) {
				return nil
			}
			info, errInfo := d.Info()
			if errInfo != nil {
				return nil
			}
			list = append(list, solCandidate{rel: filepath.ToSlash(rel), size: info.Size()})
			return nil
		})
		return list
	}

	list := gather(len(scopePaths) > 0)
	if len(list) == 0 && len(scopePaths) > 0 {
		list = gather(false)
	}
	// Trie par taille décroissante (les contrats cœur sont généralement les plus riches)
	sort.Slice(list, func(i, j int) bool {
		if list[i].size != list[j].size {
			return list[i].size > list[j].size
		}
		return list[i].rel < list[j].rel
	})

	if len(list) > maxFiles {
		list = list[:maxFiles]
	}
	res := make([]string, 0, len(list))
	for _, c := range list {
		res = append(res, c.rel)
	}
	return res
}

// runSemgrep exécute Semgrep sur le workspace en lui passant impérativement
// un chemin ABSOLU vers "semgrep-rules.yml" : ainsi, même lorsque "cmd.Dir"
// vaut "/tmp/armature-target-*", Semgrep charge toujours vos règles légitimes
// et ne peut ni échouer silencieusement ni exécuter un fichier planté par un
// dépôt tiers.
func runSemgrep(ctx context.Context, workspace, rulesPath, sandboxUser, sandboxHome string, scopePaths []string, priorityFiles map[string]bool) string {
	if _, err := exec.LookPath("semgrep"); err != nil {
		return ""
	}
	cleanRules := strings.TrimSpace(rulesPath)
	if cleanRules == "" {
		return ""
	}
	absRulesPath, errAbs := filepath.Abs(cleanRules)
	if errAbs != nil {
		return ""
	}
	info, errStat := os.Stat(absRulesPath)
	if errStat != nil || info.IsDir() {
		log.Printf("⚠️ [SEMGREP] Fichier de règles introuvable : analyse Semgrep ignorée.")
		return ""
	}

	// Construction des arguments avec chemin absolu vers les règles + exclusions
	args := []string{"--config", absRulesPath, "--json", "--quiet"}
	for _, pat := range semgrepExcludePatterns {
		args = append(args, "--exclude", pat)
	}
	args = append(args, ".")

	// Isolation stdout/stderr + environnement purgé + utilisateur sandbox
	outStdout, _, _ := runUntrustedCommandSeparateOut(ctx, workspace, sandboxUser, sandboxHome, 2*time.Minute, nil, "semgrep", args...)
	idx := strings.Index(outStdout, "{")
	if idx == -1 {
		return ""
	}

	var parsed struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			Extra struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
			} `json:"extra"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(outStdout[idx:]), &parsed); err != nil || len(parsed.Results) == 0 {
		return ""
	}

	var sb strings.Builder
	kept := 0
	for _, r := range parsed.Results {
		// Double garde Go : ignore tout signal hors contrats de production ou hors scope_paths
		if isExcludedSolidityPath(r.Path) {
			continue
		}
		if len(scopePaths) > 0 && !matchesScopePaths(r.Path, scopePaths) {
			continue
		}
		if norm := normalizeRelPath(r.Path); norm != "" && norm != "." {
			priorityFiles[norm] = true
		}
		if kept >= 25 {
			continue
		}
		if kept == 0 {
			sb.WriteString("Semgrep DeFi Signals:\n")
		}
		sb.WriteString(fmt.Sprintf("- [%s] %s (%s:%d): %s\n",
			r.Extra.Severity, r.CheckID, r.Path, r.Start.Line, r.Extra.Message))
		kept++
	}
	return sb.String()
}

// parseAderynJSON extrait les détections High/Low d'un rapport JSON produit par
// Aderyn (Cyfrin), filtre les bibliothèques/tests et hors-périmètre, et promeut
// chaque fichier signalé en Rang 0 ("priorityFiles").
func parseAderynJSON(raw []byte, scopePaths []string, priorityFiles map[string]bool) string {
	idx := bytes.IndexByte(raw, '{')
	if idx == -1 {
		return ""
	}

	type aderynInstance struct {
		ContractPath string `json:"contract_path"`
		LineNo       int    `json:"line_no"`
	}
	type aderynIssue struct {
		Title        string           `json:"title"`
		Description  string           `json:"description"`
		DetectorName string           `json:"detector_name"`
		Instances    []aderynInstance `json:"instances"`
	}
	var parsed struct {
		HighIssues struct {
			Issues []aderynIssue `json:"issues"`
		} `json:"high_issues"`
		LowIssues struct {
			Issues []aderynIssue `json:"issues"`
		} `json:"low_issues"`
	}
	if err := json.Unmarshal(raw[idx:], &parsed); err != nil {
		return ""
	}

	var sb strings.Builder
	kept := 0
	processGroup := func(severity string, issues []aderynIssue) {
		for _, iss := range issues {
			var locs []string
			for _, inst := range iss.Instances {
				rel := strings.TrimSpace(inst.ContractPath)
				if rel == "" || isExcludedSolidityPath(rel) {
					continue
				}
				if len(scopePaths) > 0 && !matchesScopePaths(rel, scopePaths) {
					continue
				}
				if norm := normalizeRelPath(rel); norm != "" && norm != "." {
					priorityFiles[norm] = true
				}
				if len(locs) < 4 {
					if inst.LineNo > 0 {
						locs = append(locs, fmt.Sprintf("%s:%d", filepath.ToSlash(rel), inst.LineNo))
					} else {
						locs = append(locs, filepath.ToSlash(rel))
					}
				}
			}
			if len(locs) == 0 || kept >= 20 {
				continue
			}
			if kept == 0 {
				sb.WriteString("Aderyn Rust AST Signals:\n")
			}
			label := strings.TrimSpace(iss.DetectorName)
			if label == "" {
				label = strings.TrimSpace(iss.Title)
			}
			sb.WriteString(fmt.Sprintf("- [%s] %s (%s): %s\n",
				severity, label, strings.Join(locs, ", "), truncateStr(strings.TrimSpace(iss.Title), 180)))
			kept++
		}
	}

	processGroup("HIGH", parsed.HighIssues.Issues)
	processGroup("LOW", parsed.LowIssues.Issues)
	return sb.String()
}

// runAderyn exécute Aderyn (analyseur AST Rust de Cyfrin) de manière isolée
// sous "sandboxUser" si le binaire est présent dans PATH. Si Aderyn est absent
// ou ne parvient pas à parser le projet, retourne silencieusement "" sans bloquer.
func runAderyn(ctx context.Context, workspace, sandboxUser, sandboxHome string, scopePaths []string, priorityFiles map[string]bool) string {
	if _, err := exec.LookPath("aderyn"); err != nil {
		return ""
	}

	outDir := ""
	if sandboxHome != "" {
		outDir = sandboxHome
	}
	outFile, errTmp := os.CreateTemp(outDir, "armature-aderyn-*.json")
	if errTmp != nil {
		return ""
	}
	outPath := outFile.Name()
	_ = outFile.Close()
	_ = os.Chmod(outPath, 0o666)
	defer os.Remove(outPath)

	_, _, _ = runUntrustedCommandSeparateOut(
		ctx, workspace, sandboxUser, sandboxHome, 2*time.Minute, nil,
		"aderyn", ".", "--output", outPath,
	)

	data, errRead := os.ReadFile(outPath)
	if errRead != nil || len(bytes.TrimSpace(data)) == 0 {
		return ""
	}
	return parseAderynJSON(data, scopePaths, priorityFiles)
}

// runSlither exécute Slither en isolant :
//   - stdout et stderr (évite que les avertissements solc corrompent le JSON)
//   - l'environnement enfant + l'UID (sandboxUser) + HOME isolé (sandboxHome)
//   - la configuration Slither via un fichier temporaire vide ("{}") HORS du workspace
//   - le framework crytic-compile ("foundry" sur "." si foundry.toml, sinon
//     "solc" ciblant directement les fichiers .sol métier pour éviter l'erreur
//     "InvalidCompilation: . is a directory" et bloquer Hardhat/Truffle JS)
//   - la version solc sélectionnée dynamiquement via SOLC_VERSION.
func runSlither(ctx context.Context, workspace, sandboxUser, sandboxHome, detectedSolc string, scopePaths []string, priorityFiles map[string]bool) string {
	if _, err := exec.LookPath("slither"); err != nil {
		return ""
	}

	cfgFile, errCfg := os.CreateTemp("", "armature-slither-cfg-*.json")
	if errCfg != nil {
		return ""
	}
	cfgPath := cfgFile.Name()
	defer os.Remove(cfgPath)

	if _, errWrite := cfgFile.WriteString("{}\n"); errWrite != nil {
		_ = cfgFile.Close()
		return ""
	}
	if errClose := cfgFile.Close(); errClose != nil {
		return ""
	}
	_ = os.Chmod(cfgPath, 0o644)

	var extraEnv []string
	if detectedSolc != "" {
		extraEnv = append(extraEnv, "SOLC_VERSION="+detectedSolc)
	}

	framework := "solc"
	targets := []string{"."}
	if _, errF := os.Stat(filepath.Join(workspace, "foundry.toml")); errF == nil {
		framework = "foundry"
	} else {
		targets = selectSolcEntrypointFiles(workspace, scopePaths, 3)
		if len(targets) == 0 {
			return ""
		}
	}

	var solcRemaps string
	if framework == "solc" {
		if remapsBytes, errR := os.ReadFile(filepath.Join(workspace, "remappings.txt")); errR == nil {
			var remaps []string
			for _, ln := range strings.Split(string(remapsBytes), "\n") {
				if t := strings.TrimSpace(ln); t != "" && !strings.HasPrefix(t, "#") {
					remaps = append(remaps, t)
				}
			}
			if len(remaps) > 0 {
				solcRemaps = strings.Join(remaps, " ")
			}
		}
	}

	type slitherDetector struct {
		Check       string `json:"check"`
		Impact      string `json:"impact"`
		Confidence  string `json:"confidence"`
		Description string `json:"description"`
		Elements    []struct {
			SourceMapping struct {
				FilenameRelative string `json:"filename_relative"`
			} `json:"source_mapping"`
		} `json:"elements"`
	}

	var sb strings.Builder
	seenSignals := make(map[string]bool)
	kept := 0
	anySuccess := false

	for _, targetArg := range targets {
		slitherArgs := []string{
			targetArg,
			"--config-file", cfgPath,
			"--compile-force-framework", framework,
			"--json", "-",
			"--exclude-informational",
			"--exclude-low",
			"--filter-paths", slitherFilterPathsRegex,
		}
		if solcRemaps != "" {
			slitherArgs = append(slitherArgs, "--solc-remaps", solcRemaps)
		}

		outStdout, _, _ := runUntrustedCommandSeparateOut(
			ctx, workspace, sandboxUser, sandboxHome, 2*time.Minute, extraEnv,
			"slither", slitherArgs...,
		)
		idx := strings.Index(outStdout, "{")
		if idx == -1 {
			continue
		}

		var parsed struct {
			Results struct {
				Detectors []slitherDetector `json:"detectors"`
			} `json:"results"`
		}
		if err := json.Unmarshal([]byte(outStdout[idx:]), &parsed); err != nil {
			continue
		}
		anySuccess = true

		for _, d := range parsed.Results.Detectors {
			hasProductionElement := len(d.Elements) == 0
			for _, el := range d.Elements {
				relPath := strings.TrimSpace(el.SourceMapping.FilenameRelative)
				if relPath == "" {
					continue
				}
				if !isExcludedSolidityPath(relPath) && (len(scopePaths) == 0 || matchesScopePaths(relPath, scopePaths)) {
					hasProductionElement = true
					if norm := normalizeRelPath(relPath); norm != "" && norm != "." {
						priorityFiles[norm] = true
					}
				}
			}
			if !hasProductionElement || kept >= 20 {
				continue
			}
			desc := strings.ReplaceAll(strings.TrimSpace(d.Description), "\n", " ")
			sigKey := d.Check + "|" + truncateStr(desc, 120)
			if seenSignals[sigKey] {
				continue
			}
			seenSignals[sigKey] = true
			if kept == 0 {
				sb.WriteString("Slither High/Medium Signals:\n")
			}
			sb.WriteString(fmt.Sprintf("- [%s/%s] %s: %s\n", d.Impact, d.Confidence, d.Check, truncateStr(desc, 220)))
			kept++
		}
	}

	if !anySuccess {
		log.Printf("ℹ️ [SLITHER] Compilation non disponible sur cette cible (framework=%s, non bloquant).", framework)
	}
	return sb.String()
}

// resolveLocalSolcBinary localise un binaire "solc" déjà installé sur le runner
// (via solc-select ou PATH) afin que "forge test --offline --use <solc>" puisse
// compiler localement sans jamais dépendre d'un téléchargement réseau "~/.svm".
func resolveLocalSolcBinary(detectedVer string) string {
	if detectedVer != "" {
		if realHome := strings.TrimSpace(os.Getenv("HOME")); realHome != "" {
			cand := filepath.Join(realHome, ".solc-select", "artifacts", "solc-"+detectedVer, "solc-"+detectedVer)
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return cand
			}
		}
	}
	if p, err := exec.LookPath("solc"); err == nil {
		return p
	}
	return ""
}

// stripANSICodes supprime toute séquence de couleur/style terminal ANSI
// ("\x1b[...m") afin de garder des signaux Foundry propres et compacts.
func stripANSICodes(s string) string {
	return ansiEscapeRegex.ReplaceAllString(s, "")
}

// runFoundryInvariantFuzzing exécute les tests d'invariants Foundry existants
// du dépôt ("forge test --offline --use <solc> --match-test invariant --fuzz-runs 64")
// sous l'utilisateur isolé "nobody" (sans accès réseau ni FFI). Retourne les
// échecs "[FAIL]" détectés (nettoyés des codes ANSI) pour les injecter dans Gemini.
func runFoundryInvariantFuzzing(ctx context.Context, workspace, sandboxUser, sandboxHome, detectedSolc string) string {
	if _, err := exec.LookPath("forge"); err != nil {
		return ""
	}
	if _, err := os.Stat(filepath.Join(workspace, "foundry.toml")); err != nil {
		return ""
	}

	var extraEnv []string
	forgeArgs := []string{"test", "--offline", "--match-test", "invariant", "--fuzz-runs", "64"}
	if detectedSolc != "" {
		extraEnv = append(extraEnv, "SOLC_VERSION="+detectedSolc)
	}
	if solcBin := resolveLocalSolcBinary(detectedSolc); solcBin != "" {
		forgeArgs = append(forgeArgs, "--use", solcBin)
	}

	// Exécuté en mode hors-ligne (--offline --use <solc>), sous utilisateur
	// sandbox + HOME isolé, avec FOUNDRY_FFI=false, FOUNDRY_FS_PERMISSIONS=[] et NO_COLOR=1.
	out, err := runUntrustedCommandWithTimeout(ctx, workspace, sandboxUser, sandboxHome, 3*time.Minute, extraEnv,
		"forge", forgeArgs...)
	cleanOut := stripANSICodes(out)
	if err == nil || strings.TrimSpace(cleanOut) == "" {
		return ""
	}
	if strings.Contains(cleanOut, "[FAIL") {
		return "Foundry Invariant Fuzzing Failures:\n" + truncateStr(cleanOut, 2500) + "\n"
	}
	return ""
}

// ==============================================================================
// 6. ANALYSE COGNITIVE GEMINI (x-goog-api-key, MULTI-BLOCS THOUGHT, RETRY)
// ==============================================================================

// isGeminiAccountQuotaExhausted détecte un HTTP 429 définitif de quota compte /
// facturation Google AI Studio ("You exceeded your current quota, please check
// your plan and billing details") afin d'arrêter immédiatement les retries
// inutiles et de déclencher le coupe-circuit quotidien sur le VPS-1.
func isGeminiAccountQuotaExhausted(statusCode int, body []byte) bool {
	if statusCode != http.StatusTooManyRequests {
		return false
	}
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, "exceeded your current quota") ||
		strings.Contains(lower, "check your plan and billing") ||
		strings.Contains(lower, "billing details") ||
		strings.Contains(lower, "generate_requests_per_model_per_day") ||
		strings.Contains(lower, "requests per day")
}

// isRetryableGeminiStatus identifie les codes HTTP transitoires de l'API
// Gemini (HTTP 429 rate-limit et erreurs serveur 5xx) justifiant un retry.
func isRetryableGeminiStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// normalizeConfidenceScore ramène tout score de confiance renvoyé par Gemini
// dans l'intervalle [0.0, 1.0] (convertit automatiquement un pourcentage 85 -> 0.85).
func normalizeConfidenceScore(score float64) float64 {
	if math.IsNaN(score) || math.IsInf(score, 0) || score <= 0 {
		return 0.0
	}
	if score > 1.0 && score <= 100.0 {
		score = score / 100.0
	}
	if score > 1.0 {
		return 1.0
	}
	return score
}

// callGeminiInvariantPass exécute la Passe 1 de l'audit Multi-Passes sur les
// cibles à fort ROI (concours = 100, First-Mover = 98, commits/upgrades = 95).
// Elle lit la documentation officielle (README/scope) et le code Solidity pour
// produire une carte compacte :
//   1. Invariants financiers & équations comptables critiques
//   2. Hypothèses de confiance & Known Issues (pour éviter les faux positifs)
//   3. Interactions cross-contract, callbacks (flash loans/hooks) et états partagés
// Un échec de cette passe reste non bloquant : la Passe 2 s'exécute quand même.
func callGeminiInvariantPass(
	ctx context.Context,
	client *http.Client,
	apiKey, model, thinkingLevel string,
	t BatchTargetItem,
	docsContext, solidityBundle string,
) (string, int, bool) {
	if apiKey == "" {
		return "", 0, false
	}

	var prompt strings.Builder
	prompt.WriteString("You are a lead DeFi protocol architect performing Pass 1 (Architecture & Invariant Mapping) before a deep security audit.\n")
	prompt.WriteString("Extract a concise, high-signal technical map covering ONLY:\n")
	prompt.WriteString("1. CORE FINANCIAL INVARIANTS (exact accounting equations, share/asset ratios, collateral/debt bounds, conservation of value).\n")
	prompt.WriteString("2. CROSS-CONTRACT & CALLBACK FLOWS (external calls, hooks, flash-loan/ERC-777/ERC-4626/LayerZero/CCIP callbacks, multi-contract shared state).\n")
	prompt.WriteString("3. TRUST ASSUMPTIONS, OUT-OF-SCOPE & KNOWN ISSUES from README/Scope/Program Rules (explicitly list trusted roles or known issues that MUST NOT be reported as bugs).\n")
	prompt.WriteString("Keep the response under 1200 words in plain Markdown bullet points.\n\n")
	prompt.WriteString(fmt.Sprintf("Program: %s (%s) | Category: %s | Target: %s\n",
		t.ProgramName, t.Platform, t.ProtocolCategory, t.RepoFullName))

	if strings.TrimSpace(t.OutOfScopeRules) != "" {
		prompt.WriteString("\n--- OUT OF SCOPE RULES ---\n")
		prompt.WriteString(truncateStr(t.OutOfScopeRules, 2000) + "\n")
	}
	if strings.TrimSpace(docsContext) != "" {
		prompt.WriteString("\n--- PROTOCOL README & OFFICIAL SCOPE ---\n")
		prompt.WriteString(truncateStr(docsContext, maxDocsBudgetChars) + "\n")
	}
	prompt.WriteString("\n--- SOLIDITY SOURCE CODE ---\n")
	prompt.WriteString(solidityBundle)

	reqURL := fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent", model)
	genCfg := map[string]any{
		"temperature":     0.1,
		"maxOutputTokens": geminiPass1MaxOutputTokens,
	}
	if thinkingLevel != "" {
		genCfg["thinkingConfig"] = map[string]any{
			"thinkingLevel": "LOW",
		}
	}
	bodyMap := map[string]any{
		"contents": []map[string]any{
			{"parts": []map[string]string{{"text": prompt.String()}}},
		},
		"generationConfig": genCfg,
	}
	raw, _ := json.Marshal(bodyMap)

	var (
		respBytes              []byte
		callsUsed              int
		retriedWithoutThinkCfg bool
	)
	for attempt := 0; attempt <= len(workerRetryBackoffs); attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(raw))
		if err != nil {
			return "", callsUsed, false
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-goog-api-key", apiKey)

		callsUsed++
		resp, err := client.Do(req)
		if err != nil {
			log.Printf("⚠️ [PASS 1] Échec réseau (non bloquant) : %v", redactSecretError(err, apiKey))
			return "", callsUsed, false
		}
		b, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if readErr != nil {
			return "", callsUsed, false
		}

		if resp.StatusCode == http.StatusBadRequest && !retriedWithoutThinkCfg {
			if _, hasThink := genCfg["thinkingConfig"]; hasThink && strings.Contains(strings.ToLower(string(b)), "thinking") {
				retriedWithoutThinkCfg = true
				delete(genCfg, "thinkingConfig")
				raw, _ = json.Marshal(bodyMap)
				attempt--
				continue
			}
		}

		// Arrêt immédiat si le quota de compte/facturation Google AI Studio est épuisé :
		// inutile de retenter 3 fois en Passe 1 puis encore 3 fois en Passe 2.
		if isGeminiAccountQuotaExhausted(resp.StatusCode, b) {
			log.Printf("🛑 [PASS 1] Quota compte/facturation Gemini épuisé (HTTP 429) : arrêt immédiat.")
			return "", callsUsed, true
		}

		if isRetryableGeminiStatus(resp.StatusCode) && attempt < len(workerRetryBackoffs) {
			wait := workerRetryBackoffs[attempt]
			select {
			case <-ctx.Done():
				return "", callsUsed, false
			case <-time.After(wait):
				continue
			}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			log.Printf("⚠️ [PASS 1] Gemini HTTP %d (non bloquant, passage direct en Passe 2).", resp.StatusCode)
			return "", callsUsed, false
		}
		respBytes = b
		break
	}

	var apiResp struct {
		Candidates []struct {
			Content struct {
				Parts []geminiContentPart `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(respBytes, &apiResp); err != nil || len(apiResp.Candidates) == 0 {
		return "", callsUsed, false
	}
	text, hasNonThought := extractGeminiResponseText(apiResp.Candidates[0].Content.Parts)
	if !hasNonThought || strings.TrimSpace(text) == "" {
		return "", callsUsed, false
	}
	return truncateStr(strings.TrimSpace(text), maxInvariantMapChars), callsUsed, false
}

// callGeminiAudit exécute la Passe 2 (chasse profonde aux vulnérabilités
// critiques/élevées) sur le modèle worker ("gemini-4-hydrogen") :
//   - Injecte les règles Out-of-Scope, README/Scope, la carte d'invariants de
//     Passe 1, les 5 motifs Positive RAG, les signaux Semgrep/Aderyn/Slither/Forge,
//     le git diff incrémental et le bundle Solidity (jusqu'à 280 000 caractères).
//   - Élève automatiquement "thinkingLevel" à "HIGH" sur les cibles >= 95.
//   - Impose un schéma JSON natif ("responseSchema"), filtre les blocs "thought",
//     gère le repli auto HTTP 400 et réessaie jusqu'à 2 fois sur 429/5xx.
func callGeminiAudit(
	ctx context.Context,
	client *http.Client,
	apiKey, model, thinkingLevel string,
	t BatchTargetItem,
	docsContext, invariantMap, staticSignals, gitDiff, solidityBundle string,
) ([]IncomingFinding, int, error) {
	if apiKey == "" {
		return nil, 0, errors.New("GEMINI_API_KEY absente dans le worker")
	}

	// Sur les cibles à très fort ROI (concours = 100, First-Mover = 98,
	// commits/upgrades = 95), élève automatiquement le niveau de réflexion de
	// MEDIUM à HIGH pour maximiser la profondeur de détection logique.
	effectiveThinkingLevel := thinkingLevel
	if effectiveThinkingLevel == "MEDIUM" && t.PriorityScore >= multiPassPriorityThreshold {
		effectiveThinkingLevel = "HIGH"
	}

	var prompt strings.Builder
	prompt.WriteString("You are a senior defensive Smart Contract Security Auditor performing deep vulnerability hunting.\n")
	prompt.WriteString("Analyze the provided Solidity code for real, exploitable Medium, High, or Critical vulnerabilities, specifically targeting:\n")
	prompt.WriteString("- Violated financial invariants, share/collateral/debt accounting corruption, rounding & precision exploits\n")
	prompt.WriteString("- Cross-contract state desynchronization, multi-step attack sequences, flash-loan/callback/hook reentrancy\n")
	prompt.WriteString("- Access control flaws, oracle manipulation/staleness, proxy/upgrade storage flaws, cross-chain replay/spoofing\n")
	prompt.WriteString("Do NOT report gas optimizations, style issues, centralization/trusted-owner risks, README Known Issues, or Out-of-Scope items.\n\n")

	prompt.WriteString(fmt.Sprintf("Program: %s (%s) | Category: %s | Target: %s\n",
		t.ProgramName, t.Platform, t.ProtocolCategory, t.RepoFullName))

	if strings.TrimSpace(t.OutOfScopeRules) != "" {
		prompt.WriteString("\n--- OUT OF SCOPE RULES ---\n")
		prompt.WriteString(truncateStr(t.OutOfScopeRules, 2000) + "\n")
	}

	if strings.TrimSpace(docsContext) != "" {
		prompt.WriteString("\n--- PROTOCOL README & OFFICIAL SCOPE ---\n")
		prompt.WriteString(truncateStr(docsContext, maxDocsBudgetChars) + "\n")
	}

	if strings.TrimSpace(invariantMap) != "" {
		prompt.WriteString("\n--- PASS 1 INVARIANT & CROSS-CONTRACT MAP ---\n")
		prompt.WriteString(truncateStr(invariantMap, maxInvariantMapChars) + "\n")
	}

	if len(t.PositivePatterns) > 0 {
		prompt.WriteString("\n--- POSITIVE RAG DEFENSIVE CHECKLIST (FOCUS AREAS) ---\n")
		for _, pat := range t.PositivePatterns {
			prompt.WriteString("- " + pat + "\n")
		}
	}

	if strings.TrimSpace(staticSignals) != "" {
		prompt.WriteString("\n--- STATIC ANALYSIS & FUZZING SIGNALS (SEMGREP / ADERYN / SLITHER / FOUNDRY) ---\n")
		prompt.WriteString(truncateStr(staticSignals, maxStaticBudgetChars) + "\n")
	}

	if strings.TrimSpace(gitDiff) != "" {
		prompt.WriteString("\n--- RECENT SOLIDITY GIT DIFF (HIGHEST PRIORITY) ---\n")
		prompt.WriteString(gitDiff + "\n")
	}

	prompt.WriteString("\n--- SOLIDITY SOURCE CODE ---\n")
	prompt.WriteString(solidityBundle)
	prompt.WriteString("\n\nReturn ONLY a valid JSON object matching:\n")
	prompt.WriteString(`{"findings":[{"title":"Concise English title","severity":"critical|high|medium|low","category":"e.g. Reentrancy / Oracle / ERC4626","file_path":"path/File.sol","function_name":"funcName","invariant_violated":"Exact invariant broken","root_cause":"Concrete technical root cause in English","impact_summary":"Concrete financial or protocol impact in English","recommended_fix":"Defensive mitigation in English","confidence_score":0.85}]}`)
	prompt.WriteString("\nIf no concrete vulnerability is found, return {\"findings\":[]}.")

	// Clé transmise exclusivement dans l'en-tête HTTP "x-goog-api-key" (jamais dans l'URL)
	// Schéma JSON natif Gemini + thinkingConfig borné + maxOutputTokens=16384.
	reqURL := fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent",
		model)
	genCfg := map[string]any{
		"temperature":      0.1,
		"maxOutputTokens":  geminiMaxOutputTokens,
		"responseMimeType": "application/json",
		"responseSchema": map[string]any{
			"type": "OBJECT",
			"properties": map[string]any{
				"findings": map[string]any{
					"type": "ARRAY",
					"items": map[string]any{
						"type": "OBJECT",
						"properties": map[string]any{
							"title":              map[string]any{"type": "STRING"},
							"severity":           map[string]any{"type": "STRING", "enum": []string{"critical", "high", "medium", "low"}},
							"category":           map[string]any{"type": "STRING"},
							"file_path":          map[string]any{"type": "STRING"},
							"function_name":      map[string]any{"type": "STRING"},
							"invariant_violated": map[string]any{"type": "STRING"},
							"root_cause":         map[string]any{"type": "STRING"},
							"impact_summary":     map[string]any{"type": "STRING"},
							"recommended_fix":    map[string]any{"type": "STRING"},
							"confidence_score":   map[string]any{"type": "NUMBER"},
						},
						"required": []string{"title", "severity", "category", "file_path", "function_name", "invariant_violated", "root_cause", "impact_summary", "recommended_fix", "confidence_score"},
					},
				},
			},
			"required": []string{"findings"},
		},
	}
	if effectiveThinkingLevel != "" {
		genCfg["thinkingConfig"] = map[string]any{
			"thinkingLevel": effectiveThinkingLevel,
		}
	}
	bodyMap := map[string]any{
		"contents": []map[string]any{
			{"parts": []map[string]string{{"text": prompt.String()}}},
		},
		"generationConfig": genCfg,
	}
	raw, _ := json.Marshal(bodyMap)

	var (
		respBytes              []byte
		callsUsed              int
		retriedWithoutThinkCfg bool
	)

	// 1 tentative initiale + jusqu'à 2 retries (15s, 30s) sur HTTP 429 ou 5xx
	// + repli auto sans thinkingConfig si le modèle configuré ne supporte pas thinkingLevel.
	for attempt := 0; attempt <= len(workerRetryBackoffs); attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(raw))
		if err != nil {
			return nil, callsUsed, redactSecretError(err, apiKey)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-goog-api-key", apiKey)

		callsUsed++
		resp, err := client.Do(req)
		if err != nil {
			return nil, callsUsed, redactSecretError(err, apiKey)
		}
		b, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if readErr != nil {
			return nil, callsUsed, redactSecretError(readErr, apiKey)
		}

		if resp.StatusCode == http.StatusBadRequest && !retriedWithoutThinkCfg {
			if _, hasThink := genCfg["thinkingConfig"]; hasThink && strings.Contains(strings.ToLower(string(b)), "thinking") {
				retriedWithoutThinkCfg = true
				delete(genCfg, "thinkingConfig")
				raw, _ = json.Marshal(bodyMap)
				log.Printf("ℹ️ [WORKER GEMINI] Modèle %s incompatible avec thinkingLevel : repli automatique sans thinkingConfig.", model)
				attempt--
				continue
			}
		}

		if isGeminiAccountQuotaExhausted(resp.StatusCode, b) {
			errQuota := fmt.Errorf("%w (HTTP 429) : %s", errGeminiQuotaExhausted, truncateStr(string(b), 240))
			return nil, callsUsed, redactSecretError(errQuota, apiKey)
		}

		if isRetryableGeminiStatus(resp.StatusCode) {
			if attempt < len(workerRetryBackoffs) {
				wait := workerRetryBackoffs[attempt]
				log.Printf("⏳ [WORKER HTTP %d] Attente %v avant retry (%d/%d)...",
					resp.StatusCode, wait, attempt+1, len(workerRetryBackoffs))
				select {
				case <-ctx.Done():
					return nil, callsUsed, ctx.Err()
				case <-time.After(wait):
					continue
				}
			}
			errPersist := fmt.Errorf("Gemini HTTP %d persistant : %s", resp.StatusCode, truncateStr(string(b), 300))
			return nil, callsUsed, redactSecretError(errPersist, apiKey)
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			errHTTP := fmt.Errorf("Gemini HTTP %d : %s", resp.StatusCode, truncateStr(string(b), 300))
			return nil, callsUsed, redactSecretError(errHTTP, apiKey)
		}
		respBytes = b
		break
	}

	var apiResp struct {
		PromptFeedback struct {
			BlockReason string `json:"blockReason"`
		} `json:"promptFeedback"`
		Candidates []struct {
			FinishReason string `json:"finishReason"`
			Content      struct {
				Parts []geminiContentPart `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(respBytes, &apiResp); err != nil {
		return nil, callsUsed, err
	}
	if len(apiResp.Candidates) == 0 || len(apiResp.Candidates[0].Content.Parts) == 0 {
		if br := strings.TrimSpace(apiResp.PromptFeedback.BlockReason); br != "" {
			log.Printf("⚠️ [GEMINI] Réponse sans candidat (blockReason=%s) pour cible #%d.", br, t.TargetID)
		}
		return nil, callsUsed, nil
	}
	finishReason := strings.TrimSpace(apiResp.Candidates[0].FinishReason)
	if strings.EqualFold(finishReason, "MAX_TOKENS") {
		log.Printf("⚠️ [GEMINI] Réponse atteignant maxOutputTokens (%d) pour cible #%d.",
			geminiMaxOutputTokens, t.TargetID)
	}

	// Ignore les blocs de réflexion interne ("thought": true) et assemble le JSON final
	text, hasNonThought := extractGeminiResponseText(apiResp.Candidates[0].Content.Parts)
	if !hasNonThought {
		return nil, callsUsed, fmt.Errorf("réponse Gemini tronquée avant le JSON final (finishReason=%s)", finishReason)
	}
	if text == "" {
		return nil, callsUsed, nil
	}
	if strings.HasPrefix(text, "```") {
		if idx := strings.Index(text, "\n"); idx != -1 {
			text = text[idx+1:]
		}
		text = strings.TrimSuffix(strings.TrimSpace(text), "```")
	}

	var result struct {
		Findings []IncomingFinding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &result); err != nil {
		return nil, callsUsed, fmt.Errorf("JSON Gemini invalide : %w", err)
	}

	for i := range result.Findings {
		result.Findings[i].SourceTool = "Armature-Worker(" + model + ")"
		result.Findings[i].ConfidenceScore = normalizeConfidenceScore(result.Findings[i].ConfidenceScore)
		passPrefix := ""
		if strings.TrimSpace(invariantMap) != "" {
			passPrefix = "multi-pass+"
		}
		if gitDiff != "" {
			result.Findings[i].PromptPass = passPrefix + "incremental-diff+positive-rag"
		} else {
			result.Findings[i].PromptPass = passPrefix + "full-scope+positive-rag"
		}
	}
	return result.Findings, callsUsed, nil
}

// ==============================================================================
// 7. CONFIGURATION & POINT D'ENTRÉE PRINCIPAL DU WORKER
// ==============================================================================

// loadWorkerConfig charge la configuration du worker depuis les variables
// d'environnement GitHub Actions, résout immédiatement "SEMGREP_RULES_PATH"
// en chemin absolu et normalise le niveau de réflexion Gemini ("MEDIUM" par défaut).
func loadWorkerConfig() WorkerConfig {
	maxTargets, err := strconv.Atoi(strings.TrimSpace(os.Getenv("MAX_TARGETS")))
	if err != nil || maxTargets <= 0 {
		maxTargets = 1
	}
	workerID := strings.TrimSpace(os.Getenv("WORKER_ID"))
	if workerID == "" {
		workerID = "worker-1"
	}
	batchUID := strings.TrimSpace(os.Getenv("BATCH_UID"))
	if batchUID == "" {
		batchUID = fmt.Sprintf("manual-%d", time.Now().UTC().Unix())
	}

	// Résolution immédiate en chemin absolu pour éviter toute ambiguïté ou
	// détournement lorsque Semgrep s'exécute dans "/tmp/armature-target-*".
	semgrepPath := strings.TrimSpace(os.Getenv("SEMGREP_RULES_PATH"))
	if semgrepPath == "" {
		semgrepPath = "semgrep-rules.yml"
	}
	if absSemgrepPath, errAbs := filepath.Abs(semgrepPath); errAbs == nil {
		semgrepPath = absSemgrepPath
	}

	thinkingLevel := strings.ToUpper(strings.TrimSpace(os.Getenv("GEMINI_WORKER_THINKING_LEVEL")))
	switch thinkingLevel {
	case "LOW", "MEDIUM", "HIGH":
	case "OFF", "NONE":
		thinkingLevel = ""
	default:
		thinkingLevel = defaultWorkerThinkingLevel
	}

	webhookSecret := strings.TrimSpace(os.Getenv("WORKER_WEBHOOK_SECRET"))
	if webhookSecret == "" {
		// Rétrocompatibilité si l'ancien nom de variable est encore utilisé localement
		webhookSecret = strings.TrimSpace(os.Getenv("GITHUB_WEBHOOK_SECRET"))
	}

	return WorkerConfig{
		VPSAPIURL:        strings.TrimRight(strings.TrimSpace(os.Getenv("VPS_API_URL")), "/"),
		WebhookSecret:    webhookSecret,
		GeminiAPIKey:     strings.TrimSpace(os.Getenv("GEMINI_API_KEY")),
		EtherscanAPIKey:  strings.TrimSpace(os.Getenv("ETHERSCAN_API_KEY")),
		BatchUID:         batchUID,
		WorkerID:         workerID,
		MaxTargets:       maxTargets,
		SemgrepRulesPath: semgrepPath,
		SandboxUser:      strings.TrimSpace(os.Getenv("SANDBOX_USER")),
		ThinkingLevel:    thinkingLevel,
		VerboseLogs:      strings.TrimSpace(os.Getenv("ARMATURE_VERBOSE_LOGS")) == "1",
	}
}

// auditSingleTarget orchestre l'audit complet d'une cible dans un répertoire
// temporaire éphémère détruit en fin de fonction :
//  1. Acquisition sécurisée du code (GitHub ou Etherscan V2 + résolution proxy).
//  2. Préparation de la sandbox "nobody" (workspace + HOME temporaire).
//  3. Analyses statiques & fuzzing (Semgrep 22 règles, Aderyn, Slither, Foundry).
//  4. Lecture confinée de README/scope + bundle Solidity trié sur 3 rangs.
//  5. Audit Multi-Passes Gemini (Passe 1 Invariants sur >= 95 ou diff + Passe 2).
//  6. Extraction de l'extrait verbatim enrichi (5,5 Ko) pour chaque constat.
func auditSingleTarget(ctx context.Context, client *http.Client, cfg WorkerConfig, model string, t BatchTargetItem) WebhookPayload {
	payload := WebhookPayload{
		BatchUID: cfg.BatchUID,
		TargetID: t.TargetID,
		Status:   "scanned",
		Findings: []IncomingFinding{},
	}

	workspace, err := os.MkdirTemp("", "armature-target-*")
	if err != nil {
		payload.Status = "error"
		payload.ErrorMessage = truncateStr("création workspace temporaire impossible : "+err.Error(), maxWebhookErrorChars)
		return payload
	}
	defer os.RemoveAll(workspace)

	var gitDiff string
	priorityFiles := make(map[string]bool)

	switch t.SourceType {
	case "github":
		sha, resolvedBranch, diff, changed, errClone := cloneGitHubTarget(ctx, workspace, t)
		if errClone != nil {
			payload.Status = "error"
			payload.ErrorMessage = truncateStr(errClone.Error(), maxWebhookErrorChars)
			return payload
		}
		payload.CommitSHA = sha
		payload.ResolvedBranch = resolvedBranch
		gitDiff = diff
		for f := range changed {
			priorityFiles[f] = true
		}
	case "etherscan":
		snap, resolvedImpl, errEth := fetchEtherscanTarget(ctx, client, workspace, cfg.EtherscanAPIKey, t)
		if errEth != nil {
			payload.Status = "error"
			payload.ErrorMessage = truncateStr(errEth.Error(), maxWebhookErrorChars)
			return payload
		}
		payload.CommitSHA = snap
		payload.ResolvedImplementationAddr = resolvedImpl
	default:
		payload.Status = "error"
		payload.ErrorMessage = truncateStr("source_type non supporté : "+t.SourceType, maxWebhookErrorChars)
		return payload
	}

	// Prépare les permissions du workspace et un HOME temporaire inscriptible pour la sandbox
	sandboxHome, cleanupSandboxHome := prepareWorkspaceForSandbox(workspace, cfg.SandboxUser)
	defer cleanupSandboxHome()

	// Analyses statiques & fuzzing hors-ligne exécutés AVANT la collecte du bundle
	// afin d'injecter en priorité absolue (Rang 0) tous les fichiers signalés.
	// La version solc optimale est résolue une seule fois puis partagée entre Slither et Foundry.
	detectedSolc := detectMatchingSolcVersion(ctx, workspace)
	var signals strings.Builder
	signals.WriteString(runSemgrep(ctx, workspace, cfg.SemgrepRulesPath, cfg.SandboxUser, sandboxHome, t.ScopePaths, priorityFiles))
	signals.WriteString(runAderyn(ctx, workspace, cfg.SandboxUser, sandboxHome, t.ScopePaths, priorityFiles))
	signals.WriteString(runSlither(ctx, workspace, cfg.SandboxUser, sandboxHome, detectedSolc, t.ScopePaths, priorityFiles))
	signals.WriteString(runFoundryInvariantFuzzing(ctx, workspace, cfg.SandboxUser, sandboxHome, detectedSolc))

	docsContext := collectProtocolDocsContext(workspace)
	solidityBundle, fileCount := collectSolidityContext(workspace, t.ScopePaths, priorityFiles)
	if fileCount == 0 && strings.TrimSpace(gitDiff) == "" {
		log.Printf("ℹ️ Cible #%d : aucun fichier .sol de production trouvé.", t.TargetID)
		return payload
	}

	// Audit Multi-Passes : sur les cibles à très fort ROI (concours = 100,
	// First-Mover Immunefi = 98, nouveaux commits/upgrades = 95) ou avec un diff
	// Git, on exécute d'abord la Passe 1 (carte d'invariants & flux cross-contract).
	totalCallsUsed := 0
	invariantMap := ""
	if t.PriorityScore >= multiPassPriorityThreshold || strings.TrimSpace(gitDiff) != "" {
		var (
			pass1Calls     int
			quotaExhausted bool
		)
		invariantMap, pass1Calls, quotaExhausted = callGeminiInvariantPass(ctx, client, cfg.GeminiAPIKey, model, cfg.ThinkingLevel, t, docsContext, solidityBundle)
		totalCallsUsed += pass1Calls
		if quotaExhausted {
			payload.GeminiCallsUsed = totalCallsUsed
			payload.Status = "error"
			payload.QuotaExhausted = true
			payload.ErrorMessage = truncateStr(errGeminiQuotaExhausted.Error()+" (HTTP 429 en Passe 1)", maxWebhookErrorChars)
			return payload
		}
	}

	findings, pass2Calls, errAudit := callGeminiAudit(
		ctx, client, cfg.GeminiAPIKey, model, cfg.ThinkingLevel, t, docsContext, invariantMap, signals.String(), gitDiff, solidityBundle,
	)
	totalCallsUsed += pass2Calls
	payload.GeminiCallsUsed = totalCallsUsed
	if errAudit != nil {
		payload.Status = "error"
		if errors.Is(errAudit, errGeminiQuotaExhausted) {
			payload.QuotaExhausted = true
		}
		payload.ErrorMessage = truncateStr(errAudit.Error(), maxWebhookErrorChars)
		return payload
	}

	// Attache un extrait verbatim enrichi (état + modificateurs + fonction) pour le débat Sidecar & PoC Foundry
	for i := range findings {
		findings[i].CodeSnippet = extractSolidityCodeSnippet(workspace, findings[i].FilePath, findings[i].FunctionName)
	}
	payload.Findings = findings
	return payload
}

// main est le point d'entrée du worker séquentiel GitHub Actions : réclame la
// prochaine cible prioritaire au VPS-1 (HMAC-SHA256, retry x3), exécute
// l'audit complet sous un timeout global de 20 min (inférieur à la limite 25 min
// du runner), puis renvoie les résultats signés sur "/api/webhook" tout en
// gardant les journaux publics strictement anonymisés par défaut.
func main() {
	cfg := loadWorkerConfig()
	if cfg.VPSAPIURL == "" || cfg.WebhookSecret == "" {
		log.Fatal("❌ VPS_API_URL et WORKER_WEBHOOK_SECRET sont obligatoires.")
	}

	// Timeout global (20 min < timeout-minutes: 25 du runner) afin de toujours
	// renvoyer /api/webhook proprement avant l'arrêt brutal par GitHub Actions.
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(sigCtx, workerGlobalTimeout)
	defer cancel()

	client := &http.Client{Timeout: httpTimeout}

	var batchResp BatchFetchResponse
	err := signedPostJSON(
		ctx, client,
		cfg.VPSAPIURL+"/api/batch/fetch",
		cfg.WebhookSecret,
		BatchFetchRequest{
			BatchUID:   cfg.BatchUID,
			WorkerID:   cfg.WorkerID,
			MaxTargets: cfg.MaxTargets,
		},
		&batchResp,
	)
	if err != nil {
		log.Fatalf("❌ Échec récupération cible (/api/batch/fetch) : %v", err)
	}

	if batchResp.QuotaReached {
		log.Println("🛑 Quota quotidien Gemini (UTC) atteint sur le VPS-1 : arrêt propre du worker.")
		return
	}
	if len(batchResp.Targets) == 0 {
		log.Println("ℹ️ Aucune cible en attente ('pending') pour le moment.")
		return
	}

	model := strings.TrimSpace(batchResp.GeminiModel)
	if model == "" {
		model = defaultFallbackModel
	}
	log.Printf("⚙️ Worker %s démarré : %d cible(s), modèle=%s.", cfg.WorkerID, len(batchResp.Targets), model)

	for _, target := range batchResp.Targets {
		// Logs volontairement anonymisés par défaut sur dépôt public :
		// ni nom de dépôt ni nombre de constats ne sont exposés publiquement.
		if cfg.VerboseLogs {
			log.Printf("🔍 Audit cible #%d : %s (%s, score=%d, catégorie=%s, %d motifs Positive RAG).",
				target.TargetID, target.RepoFullName, target.Platform, target.PriorityScore,
				target.ProtocolCategory, len(target.PositivePatterns))
		} else {
			log.Printf("🔍 Audit cible #%d démarré (source=%s).", target.TargetID, target.SourceType)
		}

		webhookPayload := auditSingleTarget(ctx, client, cfg, model, target)

		// Contexte dédié court pour garantir l'envoi du webhook même si le timeout global vient d'expirer
		sendCtx, sendCancel := context.WithTimeout(context.Background(), 30*time.Second)
		errSend := signedPostJSON(
			sendCtx, client,
			cfg.VPSAPIURL+"/api/webhook",
			cfg.WebhookSecret,
			webhookPayload,
			nil,
		)
		sendCancel()
		if errSend != nil {
			log.Fatalf("❌ Échec envoi résultats (/api/webhook) pour cible #%d : %v", target.TargetID, errSend)
		}

		if cfg.VerboseLogs {
			log.Printf("✅ Cible #%d terminée (statut=%s, constats=%d, appels Gemini=%d).",
				target.TargetID, webhookPayload.Status, len(webhookPayload.Findings), webhookPayload.GeminiCallsUsed)
		} else {
			log.Printf("✅ Cible #%d terminée (statut=%s, appels Gemini=%d).",
				target.TargetID, webhookPayload.Status, webhookPayload.GeminiCallsUsed)
		}
	}
}
