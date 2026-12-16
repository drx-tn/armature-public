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
//      - Détection monorepo Foundry ("findFoundryProjectDir", profondeur <= 3)
//        + détection "solc" unique ("detectMatchingSolcVersion") partagée entre
//        Slither et Foundry.
//      - Semgrep : 22 règles DeFi (chemin absolu, filtrées par "scope_paths").
//      - Slither : détecteurs High/Medium + printers d'architecture
//        ("--print contract-summary" et "--print call-graph") pour nourrir les
//        prompts avec la carte exacte des contrats et appels, isolé via config
//        temporaire vide ("{}"). (Aderyn retiré car archivé en novembre 2026.)
//      - Foundry : fuzzing d'invariants hors-ligne ("forge test --offline
//        --fuzz-runs 5000 --use <solc>") sur les invariants du dépôt ET sur 5 à 10
//        tests d'invariants défensifs ("invariant_*") générés automatiquement par
//        Gemini depuis le README et les contrats cœur, sous sandbox "nobody"
//        (FOUNDRY_FFI=false, FOUNDRY_FS_PERMISSIONS=[], NO_COLOR=1).
//   4. ROUTAGE MULTI-MODÈLES GEMINI & AUDIT MULTI-PASSES :
//      - Workers rapides : "gemini-3.5-flash-lite" avec fallback automatique sur
//        "gemini-3.1-flash-lite" puis "gemini-2.5-flash-lite" (1 020 appels/jour
//        gratuits cumulés) et split anti-250K TPM (FUZZ-GEN + Passe 1 sur le 2e
//        modèle, Passe 2 sur le modèle principal = 500K TPM effectifs).
//      - Bypass contrats cœur (cibles haute valeur : CodeHawks Jour 1 score 100
//        ou gros git diff) : isole les contrats manipulant directement les fonds
//        (Vault, Pool, Router, Strategy, Lending...) et les route directement sur
//        le pool de 4 modèles lourds en rotation ("GEMINI_HEAVY_MODELS").
//      - Passe 1 (Cartographie Invariants & Cross-Contract) + Passe 2 (Chasse
//        aux failles critiques/élevées) enrichies par Positive RAG, Semgrep,
//        Slither (détecteurs + printers), contre-exemples Foundry 5000 runs,
//        README/scope et extrait verbatim enrichi (5,5 Ko incluant structs complets).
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
	defaultFallbackModel       = "gemini-3.5-flash-lite"
	defaultFallbackSecondary   = "gemini-3.1-flash-lite"
	defaultFallbackTertiary    = "gemini-2.5-flash-lite"
	defaultWorkerThinkingLevel = "MEDIUM"
	geminiMaxOutputTokens      = 16384  // Inclut les tokens de raisonnement interne + JSON final
	geminiPass1MaxOutputTokens = 4096   // Budget de sortie de la Passe 1 (carte d'invariants & flux cross-contract)
	geminiFuzzMaxOutputTokens  = 8192   // Budget de sortie pour la génération des 5-10 invariants Foundry défensifs
	maxSourceBudgetChars       = 220000 // Plafond global de code Solidity (~58k tokens : reste largement sous la limite 250k TPM)
	maxPass1SourceBudgetChars  = 140000 // Plafond dédié à la Passe 1 (~38k tokens) pour éviter tout dépassement 250k TPM
	maxDocsBudgetChars         = 24000  // Plafond pour README.md / SCOPE.md / scope.txt (invariants & Known Issues)
	maxInvariantMapChars       = 10000  // Plafond pour la synthèse Passe 1 injectée en Passe 2
	maxSlitherArchChars        = 6500   // Plafond pour Slither --print contract-summary + call-graph
	maxPerFileBudgetChars      = 40000  // Plafond maximal par fichier lorsque plus de 4 contrats sont présents
	minPerFileBudgetChars      = 14000  // Plancher minimal par fichier pour préserver la logique métier
	maxDiffBudgetChars         = 45000  // Plafond pour le git diff incrémental
	maxStaticBudgetChars       = 22000  // Plafond pour les signaux Semgrep/Slither/Foundry 5000 runs
	maxCodeSnippetBytes        = 5500   // Plafond d'extrait Solidity enrichi (état + structs + modificateurs + fonction)
	maxSnippetHeaderBytes      = 1800   // Part réservée à l'en-tête du contrat (variables d'état, structs & modificateurs)
	multiPassPriorityThreshold = 95     // Seuil d'élévation de la réflexion Passe 2 de MEDIUM à HIGH (concours/diffs/upgrades = 100, prioritaires >= 95)
	foundryInvariantFuzzRuns   = "5000" // Nombre d'itérations de fuzzing Foundry gratuites sur GitHub Actions 4-vCPU
	maxWebhookErrorChars       = 2000   // Plafond UTF-8 sûr pour le champ error_message envoyé au VPS-1
	workerGlobalTimeout        = 35 * time.Minute // < timeout-minutes: 40 du runner GitHub Actions (lot de 5 cibles séquentielles)
	minRemainingForNextTarget  = 4 * time.Minute  // Marge minimale restante avant d'entamer la cible suivante d'un lot
	interTargetDelay           = 4 * time.Second  // Pause douce anti-RPM entre 2 cibles consécutives d'un même lot
	httpTimeout                = 180 * time.Second
	zeroEVMAddress             = "0x0000000000000000000000000000000000000000"

	// Expression régulière transmise à Slither (--filter-paths) pour exclure
	// les bibliothèques tierces (lib/, @openzeppelin/, solmate...), tests,
	// mocks et scripts de déploiement.
	slitherFilterPathsRegex = `lib/|node_modules/|forge-std/|@openzeppelin/|openzeppelin-contracts/|solmate/|solady/|prb-math/|ds-test/|dependencies/|vendor/|test/|tests/|mock/|mocks/|script/|scripts/|audits/|\.t\.sol$|\.s\.sol$`
)

var (
	errGeminiQuotaExhausted = errors.New("quota de compte/facturation Gemini épuisé")
	foundrySolcConfigRegex  = regexp.MustCompile(`(?m)^\s*solc(?:_version)?\s*=\s*["'](0\.\d+\.\d+)["']`)
	foundryTestDirRegex     = regexp.MustCompile(`(?m)^\s*test\s*=\s*["']([^"']+)["']`)
	pragmaSolcVersionRegex  = regexp.MustCompile(`pragma\s+solidity\s+([^;]*?)(0\.\d+\.\d+)`)
	installedSolcVerRegex   = regexp.MustCompile(`0\.\d+\.\d+`)
	ansiEscapeRegex         = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	solContractDeclRegex    = regexp.MustCompile(`(?m)^\s*(?:abstract\s+)?(?:contract|library)\s+[A-Za-z_][A-Za-z0-9_]*`)
	solInterfaceDeclRegex   = regexp.MustCompile(`(?m)^\s*interface\s+[A-Za-z_][A-Za-z0-9_]*`)
	coreFundKeywords        = []string{
		"vault", "pool", "router", "strategy", "treasury", "lending", "staking",
		"escrow", "bridge", "manager", "market", "swap", "amm", "clearing",
		"margin", "collateral", "liquidation", "perps", "minter", "redeem", "hook",
	}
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

	// Dépendances npm Solidity/DeFi connues justifiant une installation durcie
	// ("npm --ignore-scripts") afin que Slither et Foundry puissent résoudre les
	// imports depuis "node_modules/" sans jamais installer un frontend React/Next.js.
	solidityNodeDepHints = []string{
		"@openzeppelin",
		"solmate",
		"solady",
		"@uniswap",
		"@chainlink",
		"@layerzerolabs",
		"@aave",
		"@balancer",
		"@curve",
		"@gnosis",
		"@safe-global",
		"@prb",
		"prb-math",
		"forge-std",
		"ds-test",
		"hardhat",
		"@nomicfoundation",
		"erc721a",
		"@pythnetwork",
		"@morpho-org",
		"@euler-xyz",
		"@pendle",
		"@sablier",
		"@across-protocol",
		"@axelar-network",
		"@hyperlane-xyz",
		"v4-core",
		"v4-periphery",
		"v3-core",
		"v3-periphery",
		"v2-core",
		"v2-periphery",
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
// verrouillée, l'état du quota quotidien Gemini et les listes de modèles
// (worker principal, fallbacks flash-lite et pool lourd en rotation pour le
// bypass des contrats cœur manipulant directement les fonds).
type BatchFetchResponse struct {
	Targets              []BatchTargetItem `json:"targets"`
	QuotaReached         bool              `json:"quota_reached"`
	GeminiModel          string            `json:"gemini_model"`
	GeminiFallbackModels []string          `json:"gemini_fallback_models"`
	GeminiHeavyModels    []string          `json:"gemini_heavy_models"`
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
// exécutés sur des dépôts tiers non fiables (npm, semgrep, slither, forge).
// Si "sandboxUser" (ex. "nobody") est configuré et disponible via sudo -n,
// le sous-processus tourne sous un UID distinct : il lui est impossible de
// lire "/proc/$PPID/environ" ou "/proc/$PPID/mem" du processus Go parent.
// IMPORTANT (anti-blocage EPERM sur Linux) : "sudo" étant un binaire setuid
// root, Go (non-root) ne peut pas tuer directement un processus "sudo" expiré.
// On enveloppe donc l'outil À L'INTÉRIEUR de "sudo" avec GNU "timeout -k 10s
// <N>s" (qui tourne sous le même UID "nobody" et tue tout le groupe de
// processus à la seconde exacte), complété par "cmd.WaitDelay = 5s".
func buildUntrustedCommand(ctx context.Context, dir, sandboxUser, sandboxHome string, timeout time.Duration, extraEnv []string, name string, args ...string) *exec.Cmd {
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

	// Calcul du plafond effectif en secondes (borné par la deadline restante du ctx)
	effectiveTimeout := timeout
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && (effectiveTimeout <= 0 || rem < effectiveTimeout) {
			effectiveTimeout = rem
		}
	}
	timeoutSecs := int(effectiveTimeout.Seconds())
	if timeoutSecs < 5 {
		timeoutSecs = 5
	}

	if sandboxUser != "" {
		if _, errSudo := exec.LookPath("sudo"); errSudo == nil {
			sudoArgs := make([]string, 0, len(childEnv)+len(args)+10)
			sudoArgs = append(sudoArgs, "-n", "-u", sandboxUser, "--", "env", "-i")
			sudoArgs = append(sudoArgs, childEnv...)
			if _, errTO := exec.LookPath("timeout"); errTO == nil && effectiveTimeout > 0 {
				sudoArgs = append(sudoArgs, "timeout", "-k", "10s", fmt.Sprintf("%ds", timeoutSecs))
			}
			sudoArgs = append(sudoArgs, name)
			sudoArgs = append(sudoArgs, args...)
			cmd := exec.CommandContext(ctx, "sudo", sudoArgs...)
			cmd.Dir = dir
			cmd.Env = childEnv
			cmd.WaitDelay = 5 * time.Second
			return cmd
		}
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = childEnv
	cmd.WaitDelay = 5 * time.Second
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
	cmd.WaitDelay = 5 * time.Second
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

// runUntrustedCommandWithTimeout exécute un outil tiers (ex. Foundry, npm) sur du
// code non fiable sous l'utilisateur isolé "sandboxUser" ("nobody") dans un
// environnement purgé de tout secret, en fusionnant stdout et stderr sous timeout.
// Le contexte Go dispose d'une marge (+15s) afin que GNU "timeout -k 10s"
// exécuté à l'intérieur de "nobody" termine proprement le groupe de processus.
func runUntrustedCommandWithTimeout(parent context.Context, dir, sandboxUser, sandboxHome string, timeout time.Duration, extraEnv []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout+15*time.Second)
	defer cancel()

	cmd := buildUntrustedCommand(ctx, dir, sandboxUser, sandboxHome, timeout, extraEnv, name, args...)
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
//   - url.https://github.com/.insteadOf=git@github.com: (et ssh://git@github.com/)
//     convertit automatiquement les sous-modules GitHub déclarés en SSH vers HTTPS
//     afin que "forge-std" ou OpenZeppelin se téléchargent sans clé SSH.
func runGitCommandWithTimeout(parent context.Context, dir string, timeout time.Duration, args ...string) (string, error) {
	fullArgs := make([]string, 0, len(args)+12)
	fullArgs = append(fullArgs,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.symlinks=false",
		"-c", "protocol.allow=never",
		"-c", "protocol.https.allow=always",
		"-c", "url.https://github.com/.insteadOf=git@github.com:",
		"-c", "url.https://github.com/.insteadOf=ssh://git@github.com/",
	)
	fullArgs = append(fullArgs, args...)
	return runCommandWithTimeout(parent, dir, timeout, "git", fullArgs...)
}

// runUntrustedCommandSeparateOut isole strictement stdout/stderr, purge les
// secrets et bascule sous "sandboxUser" si configuré (avec GNU "timeout -k 10s"
// interne afin d'éviter tout blocage EPERM sur "sudo").
func runUntrustedCommandSeparateOut(parent context.Context, dir, sandboxUser, sandboxHome string, timeout time.Duration, extraEnv []string, name string, args ...string) (stdout, stderr string, err error) {
	ctx, cancel := context.WithTimeout(parent, timeout+15*time.Second)
	defer cancel()

	cmd := buildUntrustedCommand(ctx, dir, sandboxUser, sandboxHome, timeout, extraEnv, name, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

// normalizeRelPath normalise un chemin relatif en slashs POSIX ("/") et en
// minuscules sans préfixe "./" afin de comparer de façon fiable les fichiers
// signalés par Git, Semgrep et Slither.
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
	// Tentative rapide avec "--depth 1", puis repli sans "--depth 1" si un
	// sous-module est épinglé sur un commit ancien non annoncé en tête de branche.
	if _, errMod := os.Stat(filepath.Join(workspace, ".gitmodules")); errMod == nil {
		if _, errSub := runGitCommandWithTimeout(ctx, workspace, 60*time.Second,
			"submodule", "update", "--init", "--recursive", "--depth", "1"); errSub != nil {
			if _, errSubFull := runGitCommandWithTimeout(ctx, workspace, 90*time.Second,
				"submodule", "update", "--init", "--recursive"); errSubFull != nil {
				log.Printf("⚠️ [GIT] Sous-modules partiels ou ignorés (non bloquant).")
			}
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

// shouldPruneAuditWalkDir retourne true pour les dossiers techniques, caches,
// tests ou bibliothèques tierces que "filepath.WalkDir" doit ignorer d'emblée
// via "filepath.SkipDir" afin de ne jamais parcourir des milliers de fichiers
// dans "node_modules/", ".git/", "lib/", "out/" ou "cache/".
func shouldPruneAuditWalkDir(dirName string) bool {
	switch strings.ToLower(strings.TrimSpace(dirName)) {
	case ".git", "node_modules", "lib", "out", "cache", "artifacts", "broadcast",
		"dependencies", "vendor", "forge-std", "test", "tests", "mock", "mocks",
		"script", "scripts", "audits", "@openzeppelin", "openzeppelin-contracts",
		"solmate", "solady", "prb-math", "ds-test":
		return true
	default:
		return false
	}
}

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

// findFoundryProjectDir localise le répertoire contenant "foundry.toml" à la
// racine du workspace ou dans un sous-dossier monorepo (profondeur <= 3, hors
// "lib/", "node_modules/", "vendor/", "dependencies/", ".git/", "out/", "cache/").
// Retourne le chemin absolu du dossier le moins profond, ou "" si absent.
func findFoundryProjectDir(workspace string) string {
	rootToml := filepath.Join(workspace, "foundry.toml")
	if info, err := os.Lstat(rootToml); err == nil && info.Mode().IsRegular() {
		return workspace
	}
	bestDir := ""
	bestDepth := 999
	skipDirs := map[string]bool{
		".git": true, "lib": true, "node_modules": true, "vendor": true,
		"dependencies": true, "out": true, "cache": true, "artifacts": true, "audits": true,
	}
	_ = filepath.WalkDir(workspace, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, errRel := filepath.Rel(workspace, path)
		if errRel != nil || rel == "." {
			return nil
		}
		depth := strings.Count(filepath.ToSlash(rel), "/")
		if d.IsDir() {
			if skipDirs[strings.ToLower(d.Name())] || depth >= 3 {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(d.Name(), "foundry.toml") && depth < bestDepth {
			bestDepth = depth
			bestDir = filepath.Dir(path)
		}
		return nil
	})
	return bestDir
}

// isCoreFundContractName identifie les contrats cœur manipulant directement les
// fonds utilisateurs (Vault, Pool, Router, Strategy, Lending, Bridge, etc.)
// afin de les prioriser et d'activer le bypass vers les modèles lourds sur les
// cibles à haute valeur (CodeHawks Jour 1 ou gros diffs Solidity).
func isCoreFundContractName(pathOrName string) bool {
	lower := strings.ToLower(filepath.Base(filepath.ToSlash(strings.TrimSpace(pathOrName))))
	for _, kw := range coreFundKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// extractCoreContractPaths recense les contrats métier locaux manipulant les
// fonds (noms de fichiers + noms repérés dans la sortie Slither contract-summary).
func extractCoreContractPaths(workspace string, scopePaths []string, slitherArchMap string) []string {
	realWorkspace, errReal := filepath.EvalSymlinks(workspace)
	if errReal != nil {
		realWorkspace = filepath.Clean(workspace)
	}
	archLower := strings.ToLower(slitherArchMap)
	var out []string
	_ = filepath.WalkDir(workspace, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path != workspace && shouldPruneAuditWalkDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, errRel := filepath.Rel(workspace, path)
		if errRel != nil || isExcludedSolidityPath(rel) || isInterfaceSolidityFile(workspace, rel) || isScopedExternalPackagePath(rel) {
			return nil
		}
		if len(scopePaths) > 0 && !matchesScopePaths(rel, scopePaths) {
			return nil
		}
		if !isRegularFileConfinedInDir(realWorkspace, path) {
			return nil
		}
		slashRel := filepath.ToSlash(rel)
		baseNoExt := strings.TrimSuffix(filepath.Base(slashRel), filepath.Ext(slashRel))
		if isCoreFundContractName(slashRel) || (archLower != "" && len(baseNoExt) >= 4 && strings.Contains(archLower, "contract "+strings.ToLower(baseNoExt)) && isCoreFundContractName(baseNoExt)) {
			out = append(out, slashRel)
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// buildModelChain construit une chaîne dédupliquée de modèles Gemini à tenter
// dans l'ordre (modèle principal suivi des fallbacks).
func buildModelChain(primary string, fallbacks []string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(m string) {
		m = strings.TrimSpace(m)
		if m == "" {
			return
		}
		if _, ok := seen[m]; ok {
			return
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	add(primary)
	for _, f := range fallbacks {
		add(f)
	}
	return out
}

// rotateHeavyModelChain construit la chaîne de modèles pour la Passe 2 en
// plaçant en tête les 4 modèles lourds ("heavyModels") avec une rotation
// déterministe selon "targetID" (répartit équitablement les 4 quotas de 20 RPD /
// 5 RPM / 250K TPM), suivis des modèles rapides "fallbackModels" (flash-lite)
// en filet de sécurité automatique si les 80 RPD lourds sont saturés.
func rotateHeavyModelChain(heavyModels, fallbackModels []string, targetID int64) []string {
	if len(heavyModels) == 0 {
		return buildModelChain("", fallbackModels)
	}
	n := len(heavyModels)
	offset := int(targetID % int64(n))
	if offset < 0 {
		offset += n
	}
	rotated := make([]string, 0, n+len(fallbackModels))
	rotated = append(rotated, heavyModels[offset:]...)
	rotated = append(rotated, heavyModels[:offset]...)
	rotated = append(rotated, fallbackModels...)
	return buildModelChain(rotated[0], rotated[1:])
}

// detectMatchingSolcVersion détecte la version Solidity dominante du workspace
// (priorité à "foundry.toml" racine ou monorepo, sinon pragmas des contrats métier)
// et la résout via un tri numérique sémantique :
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

	// 1. Priorité à une version explicitement épinglée dans foundry.toml (racine ou monorepo)
	foundryDir := findFoundryProjectDir(workspace)
	if foundryDir != "" {
		tomlPath := filepath.Join(foundryDir, "foundry.toml")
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
	}

	// 2. Analyse des pragmas Solidity sur les contrats métier (jusqu'à 40 fichiers)
	counts := make(map[string]int)
	rangeCompat := make(map[string]bool)
	scanned := 0
	_ = filepath.WalkDir(workspace, func(path string, d os.DirEntry, err error) error {
		if err != nil || scanned >= 40 {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path != workspace && shouldPruneAuditWalkDir(d.Name()) {
				return filepath.SkipDir
			}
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

	// 1. Collecte de l'en-tête du contrat (déclaration, variables d'état, structs complets et modificateurs)
	if startIdx > 0 {
		var hdr strings.Builder
		inModifier := false
		modifierLines := 0
		inStruct := false
		structLines := 0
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
			if strings.HasPrefix(lower, "struct ") {
				inStruct = true
				structLines = 0
			}
			// Ignore les lignes de fermeture de signature de fonction multi-lignes (ex. ") public returns (...) {")
			isClosingFuncSig := strings.HasPrefix(trimmed, ")")
			isNonStateDecl := isClosingFuncSig ||
				strings.HasPrefix(lower, "function ") ||
				strings.HasPrefix(lower, "event ") ||
				strings.HasPrefix(lower, "error ") ||
				strings.HasPrefix(lower, "constructor") ||
				strings.HasPrefix(lower, "receive(") ||
				strings.HasPrefix(lower, "fallback(")
			isInteresting := inModifier || inStruct ||
				strings.Contains(lower, "contract ") ||
				strings.Contains(lower, "library ") ||
				strings.HasPrefix(lower, "pragma ") ||
				strings.HasPrefix(lower, "using ") ||
				(!isNonStateDecl && (strings.HasPrefix(lower, "mapping(") ||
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
				if inStruct {
					structLines++
					if strings.Contains(trimmed, "}") || structLines >= 12 {
						inStruct = false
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
// global de 220 000 caractères (~58k tokens, sous le plafond 250k TPM) avec :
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
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if path != workspace && shouldPruneAuditWalkDir(d.Name()) {
					return filepath.SkipDir
				}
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
			if err != nil {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if path != workspace && shouldPruneAuditWalkDir(d.Name()) {
					return filepath.SkipDir
				}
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

// runSlither exécute Slither en isolant :
//   - stdout et stderr (évite que les avertissements solc corrompent le JSON)
//   - l'environnement enfant + l'UID (sandboxUser) + HOME isolé (sandboxHome)
//   - la configuration Slither via un fichier temporaire vide ("{}") HORS du workspace
//   - le framework crytic-compile ("foundry" sur le dossier foundry.toml racine
//     ou monorepo, sinon "solc" ciblant directement les fichiers .sol métier)
//   - la version solc sélectionnée dynamiquement via SOLC_VERSION.
// Retourne :
//   - signals : les détections High/Medium filtrées sur les contrats métier
//   - archMap : la carte exacte d'architecture issue des printers Slither
//     ("--print contract-summary" et "--print call-graph") pour nourrir Gemini.
func runSlither(ctx context.Context, workspace, sandboxUser, sandboxHome, detectedSolc string, scopePaths []string, priorityFiles map[string]bool) (signals string, archMap string) {
	if _, err := exec.LookPath("slither"); err != nil {
		return "", ""
	}

	cfgFile, errCfg := os.CreateTemp("", "armature-slither-cfg-*.json")
	if errCfg != nil {
		return "", ""
	}
	cfgPath := cfgFile.Name()
	defer os.Remove(cfgPath)

	if _, errWrite := cfgFile.WriteString("{}\n"); errWrite != nil {
		_ = cfgFile.Close()
		return "", ""
	}
	if errClose := cfgFile.Close(); errClose != nil {
		return "", ""
	}
	_ = os.Chmod(cfgPath, 0o644)

	var extraEnv []string
	if detectedSolc != "" {
		extraEnv = append(extraEnv, "SOLC_VERSION="+detectedSolc)
	}

	workDir := workspace
	framework := "solc"
	targets := []string{"."}
	if foundryDir := findFoundryProjectDir(workspace); foundryDir != "" {
		workDir = foundryDir
		framework = "foundry"
		if workDir != workspace && sandboxUser != "" {
			_ = os.Chmod(workDir, 0o777)
		}
	} else {
		targets = selectSolcEntrypointFiles(workspace, scopePaths, 3)
		if len(targets) == 0 {
			return "", ""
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
	firstSuccessTarget := ""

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
			ctx, workDir, sandboxUser, sandboxHome, 2*time.Minute, extraEnv,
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
		if firstSuccessTarget == "" {
			firstSuccessTarget = targetArg
		}

		relFoundryPrefix := ""
		if workDir != workspace {
			if relSub, errSub := filepath.Rel(workspace, workDir); errSub == nil && relSub != "." && !strings.HasPrefix(relSub, "..") {
				relFoundryPrefix = filepath.ToSlash(relSub)
			}
		}

		for _, d := range parsed.Results.Detectors {
			hasProductionElement := len(d.Elements) == 0
			for _, el := range d.Elements {
				relPath := strings.TrimSpace(el.SourceMapping.FilenameRelative)
				if relPath == "" {
					continue
				}
				// Aligne le chemin Slither sur la racine du workspace dans les monorepos
				workspaceRel := filepath.ToSlash(relPath)
				if relFoundryPrefix != "" && !strings.HasPrefix(strings.ToLower(workspaceRel), strings.ToLower(relFoundryPrefix)+"/") {
					workspaceRel = relFoundryPrefix + "/" + strings.TrimPrefix(workspaceRel, "./")
				}
				if !isExcludedSolidityPath(workspaceRel) && (len(scopePaths) == 0 || matchesScopePaths(workspaceRel, scopePaths)) {
					hasProductionElement = true
					if norm := normalizeRelPath(workspaceRel); norm != "" && norm != "." {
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
		return sb.String(), ""
	}

	// Printers d'architecture Slither : "--print contract-summary" et "--print call-graph"
	// afin de fournir à Gemini la carte exacte des contrats, fonctions publiques et appels internes.
	var archBuf strings.Builder
	summaryArgs := []string{
		firstSuccessTarget,
		"--config-file", cfgPath,
		"--compile-force-framework", framework,
		"--filter-paths", slitherFilterPathsRegex,
		"--print", "contract-summary",
	}
	if solcRemaps != "" {
		summaryArgs = append(summaryArgs, "--solc-remaps", solcRemaps)
	}
	if sumOut, _ := runUntrustedCommandWithTimeout(ctx, workDir, sandboxUser, sandboxHome, 75*time.Second, extraEnv, "slither", summaryArgs...); strings.TrimSpace(sumOut) != "" {
		cleanSum := strings.TrimSpace(stripANSICodes(sumOut))
		// Garde uniquement les lignes informatives de contract-summary (ignore les logs de compilation)
		var keptLines []string
		for _, ln := range strings.Split(cleanSum, "\n") {
			t := strings.TrimSpace(ln)
			if t == "" || strings.HasPrefix(t, "INFO:Slither:") || strings.HasPrefix(t, "'forge ") || strings.HasPrefix(t, "Compilation warnings") {
				continue
			}
			keptLines = append(keptLines, ln)
		}
		if len(keptLines) > 0 {
			archBuf.WriteString("Slither Contract Summary:\n")
			archBuf.WriteString(truncateStr(strings.Join(keptLines, "\n"), 4000))
			archBuf.WriteString("\n")
		}
	}

	callGraphArgs := []string{
		firstSuccessTarget,
		"--config-file", cfgPath,
		"--compile-force-framework", framework,
		"--filter-paths", slitherFilterPathsRegex,
		"--print", "call-graph",
	}
	if solcRemaps != "" {
		callGraphArgs = append(callGraphArgs, "--solc-remaps", solcRemaps)
	}
	_, _ = runUntrustedCommandWithTimeout(ctx, workDir, sandboxUser, sandboxHome, 75*time.Second, extraEnv, "slither", callGraphArgs...)
	if dotFiles, errGlob := filepath.Glob(filepath.Join(workDir, "*.call-graph.dot")); errGlob == nil && len(dotFiles) > 0 {
		var edges []string
		seenEdge := make(map[string]bool)
		for _, dotPath := range dotFiles {
			if data, errRead := os.ReadFile(dotPath); errRead == nil {
				for _, ln := range strings.Split(string(data), "\n") {
					t := strings.TrimSpace(ln)
					if strings.Contains(t, "->") && !seenEdge[t] {
						seenEdge[t] = true
						edges = append(edges, t)
						if len(edges) >= 80 {
							break
						}
					}
				}
			}
			_ = os.Remove(dotPath)
		}
		if len(edges) > 0 {
			archBuf.WriteString("\nSlither Call-Graph Edges:\n")
			archBuf.WriteString(truncateStr(strings.Join(edges, "\n"), 2200))
			archBuf.WriteString("\n")
		}
	}

	return sb.String(), truncateStr(strings.TrimSpace(archBuf.String()), maxSlitherArchChars)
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
// du dépôt ("forge test --offline --use <solc> --match-test invariant --fuzz-runs 5000")
// dans le dossier racine ou monorepo ("findFoundryProjectDir") sous l'utilisateur
// isolé "nobody" (sans accès réseau ni FFI). Retourne les échecs "[FAIL]" détectés.
func runFoundryInvariantFuzzing(ctx context.Context, workspace, sandboxUser, sandboxHome, detectedSolc string) string {
	if _, err := exec.LookPath("forge"); err != nil {
		return ""
	}
	foundryDir := findFoundryProjectDir(workspace)
	if foundryDir == "" {
		return ""
	}
	if foundryDir != workspace && sandboxUser != "" {
		_ = os.Chmod(foundryDir, 0o777)
	}

	var extraEnv []string
	forgeArgs := []string{"test", "--offline", "--match-test", "invariant", "--fuzz-runs", foundryInvariantFuzzRuns}
	if detectedSolc != "" {
		extraEnv = append(extraEnv, "SOLC_VERSION="+detectedSolc)
	}
	if solcBin := resolveLocalSolcBinary(detectedSolc); solcBin != "" {
		forgeArgs = append(forgeArgs, "--use", solcBin)
	}

	// Exécuté en mode hors-ligne (--offline --use <solc>), sous utilisateur
	// sandbox + HOME isolé, avec FOUNDRY_FFI=false, FOUNDRY_FS_PERMISSIONS=[] et NO_COLOR=1.
	out, err := runUntrustedCommandWithTimeout(ctx, foundryDir, sandboxUser, sandboxHome, 3*time.Minute, extraEnv,
		"forge", forgeArgs...)
	cleanOut := stripANSICodes(out)
	if err == nil || strings.TrimSpace(cleanOut) == "" {
		return ""
	}
	if strings.Contains(cleanOut, "[FAIL") {
		return "Foundry Invariant Fuzzing Failures (5000 runs):\n" + truncateStr(cleanOut, 3000) + "\n"
	}
	return ""
}

// isSafeGeneratedInvariantSolidity vérifie que le fichier de tests d'invariants
// défensifs généré par Gemini est bien du Solidity local pur (aucun FFI, aucun
// fork réseau/RPC, aucune écriture/lecture disque via cheatcodes vm.*).
func isSafeGeneratedInvariantSolidity(src string) bool {
	lower := strings.ToLower(src)
	if !strings.Contains(lower, "pragma solidity") || !strings.Contains(lower, "function invariant_") {
		return false
	}
	forbidden := []string{
		"vm.ffi", "vm.createfork", "vm.createselectfork", "vm.rpcurl", "vm.rpc(",
		"vm.writefile", "vm.readfile", "vm.removefile", "vm.writeline", "vm.unixtime",
		"vm.env",
	}
	for _, bad := range forbidden {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	return true
}

// packageJSONNeedsSolidityInstall inspecte "package.json", "foundry.toml" et
// "remappings.txt" dans "dir" afin de déterminer si l'installation de
// "node_modules/" est réellement utile à la compilation Solidity (ex. présence
// d'@openzeppelin, solmate, solady, @uniswap, hardhat ou d'un remapping vers
// "node_modules/"). Évite d'installer inutilement un frontend React/Next.js.
func packageJSONNeedsSolidityInstall(dir string) bool {
	pkgPath := filepath.Join(dir, "package.json")
	info, err := os.Lstat(pkgPath)
	if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > 512*1024 {
		return false
	}

	// Si foundry.toml ou remappings.txt référence explicitement node_modules/,
	// on autorise l'installation même pour un paquet Solidity interne/privé.
	for _, cfgName := range []string{"foundry.toml", "remappings.txt"} {
		if raw, errR := os.ReadFile(filepath.Join(dir, cfgName)); errR == nil {
			if strings.Contains(strings.ToLower(string(raw)), "node_modules/") {
				return true
			}
		}
	}

	rawPkg, errRead := os.ReadFile(pkgPath)
	if errRead != nil {
		return false
	}
	var parsed struct {
		Dependencies     map[string]any `json:"dependencies"`
		DevDependencies  map[string]any `json:"devDependencies"`
		PeerDependencies map[string]any `json:"peerDependencies"`
	}
	if err := json.Unmarshal(rawPkg, &parsed); err != nil {
		return false
	}
	allDeps := []map[string]any{parsed.Dependencies, parsed.DevDependencies, parsed.PeerDependencies}
	for _, m := range allDeps {
		for depName := range m {
			lowerDep := strings.ToLower(strings.TrimSpace(depName))
			for _, hint := range solidityNodeDepHints {
				if lowerDep == hint || strings.HasPrefix(lowerDep, hint+"/") || strings.Contains(lowerDep, hint) {
					return true
				}
			}
		}
	}
	return false
}

// installSolidityNodeModulesIfNeeded installe de manière strictement durcie les
// dépendances npm Solidity ("@openzeppelin", "solady", etc.) lorsque le projet
// Foundry ou la racine du dépôt utilise "package.json" pour ses librairies .sol :
//   - Exécution sous utilisateur isolé "nobody" (variables d'environnement purgées)
//   - "--ignore-scripts" + "npm_config_ignore_scripts=true" obligatoires afin de
//     bloquer 100 % des scripts arbitraires "preinstall"/"postinstall" tiers
//   - Timeout borné (75 s "npm ci", repli 90 s "npm install") et totalement non bloquant.
func installSolidityNodeModulesIfNeeded(ctx context.Context, workspace, sandboxUser, sandboxHome string) {
	if _, err := exec.LookPath("npm"); err != nil {
		return
	}

	candidates := make([]string, 0, 2)
	if foundryDir := findFoundryProjectDir(workspace); foundryDir != "" {
		candidates = append(candidates, foundryDir)
	}
	if len(candidates) == 0 || filepath.Clean(candidates[0]) != filepath.Clean(workspace) {
		candidates = append(candidates, workspace)
	}

	npmExtraEnv := []string{
		"npm_config_ignore_scripts=true",
		"npm_config_registry=https://registry.npmjs.org",
		"npm_config_audit=false",
		"npm_config_fund=false",
		"npm_config_update_notifier=false",
	}
	if sandboxHome != "" {
		npmCacheDir := filepath.Join(sandboxHome, ".npm")
		_ = os.MkdirAll(npmCacheDir, 0o777)
		_ = os.Chmod(npmCacheDir, 0o777)
		npmExtraEnv = append(npmExtraEnv, "NPM_CONFIG_CACHE="+npmCacheDir)
	}

	for _, dir := range candidates {
		// Si node_modules est déjà présent et non vide, inutile de réinstaller
		if entries, errNM := os.ReadDir(filepath.Join(dir, "node_modules")); errNM == nil && len(entries) > 0 {
			continue
		}
		if !packageJSONNeedsSolidityInstall(dir) {
			continue
		}
		if sandboxUser != "" {
			_ = os.Chmod(dir, 0o777)
		}
		// Neutralise tout ".npmrc" tiers présent dans le clone temporaire afin
		// d'éviter une redirection de registre malveillante ou un plantage sur
		// un jeton d'authentification manquant (${NPM_TOKEN}).
		_ = os.Remove(filepath.Join(dir, ".npmrc"))
		if filepath.Clean(dir) != filepath.Clean(workspace) {
			_ = os.Remove(filepath.Join(workspace, ".npmrc"))
		}

		installed := false
		if lockInfo, errLock := os.Lstat(filepath.Join(dir, "package-lock.json")); errLock == nil && !lockInfo.IsDir() && lockInfo.Mode()&os.ModeSymlink == 0 {
			_, errCI := runUntrustedCommandWithTimeout(
				ctx, dir, sandboxUser, sandboxHome, 75*time.Second, npmExtraEnv,
				"npm", "ci", "--ignore-scripts", "--registry=https://registry.npmjs.org", "--no-audit", "--no-fund", "--loglevel=error",
			)
			if errCI == nil {
				installed = true
			}
		}
		if !installed {
			_, errInst := runUntrustedCommandWithTimeout(
				ctx, dir, sandboxUser, sandboxHome, 90*time.Second, npmExtraEnv,
				"npm", "install", "--ignore-scripts", "--registry=https://registry.npmjs.org", "--no-audit", "--no-fund", "--no-package-lock", "--legacy-peer-deps", "--loglevel=error",
			)
			if errInst == nil {
				installed = true
			}
		}

		if installed {
			log.Printf("📦 [NPM] Dépendances Solidity installées hors-scripts (--ignore-scripts).")
		} else {
			log.Printf("ℹ️ [NPM] Installation dépendances Solidity non aboutie (non bloquant).")
		}
	}
}

// hasForgeStdAvailable vérifie localement si la bibliothèque "forge-std/Test.sol"
// est présente (dans "lib/", "dependencies/", "node_modules/", un dossier parent
// de monorepo ou via "remappings.txt" / "foundry.toml") afin d'éviter d'appeler
// Gemini pour rédiger des invariants Foundry impossibles à importer hors-ligne.
func hasForgeStdAvailable(foundryDir, workspace string) bool {
	directCandidates := []string{
		filepath.Join(foundryDir, "lib", "forge-std", "src", "Test.sol"),
		filepath.Join(foundryDir, "node_modules", "forge-std", "src", "Test.sol"),
		filepath.Join(foundryDir, "dependencies", "forge-std", "src", "Test.sol"),
	}
	if workspace != "" && filepath.Clean(workspace) != filepath.Clean(foundryDir) {
		directCandidates = append(directCandidates,
			filepath.Join(workspace, "lib", "forge-std", "src", "Test.sol"),
			filepath.Join(workspace, "node_modules", "forge-std", "src", "Test.sol"),
		)
	}
	for _, cand := range directCandidates {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return true
		}
	}

	// Gestion Soldeer (ex. dependencies/forge-std-1.9.4/src/Test.sol)
	if depEntries, err := os.ReadDir(filepath.Join(foundryDir, "dependencies")); err == nil {
		for _, e := range depEntries {
			if e.IsDir() && strings.HasPrefix(strings.ToLower(e.Name()), "forge-std") {
				if info, errS := os.Stat(filepath.Join(foundryDir, "dependencies", e.Name(), "src", "Test.sol")); errS == nil && !info.IsDir() {
					return true
				}
			}
		}
	}

	// Vérification des remappings personnalisés dans remappings.txt ou foundry.toml
	for _, cfgName := range []string{"remappings.txt", "foundry.toml"} {
		raw, errR := os.ReadFile(filepath.Join(foundryDir, cfgName))
		if errR != nil {
			continue
		}
		for _, ln := range strings.Split(string(raw), "\n") {
			clean := strings.Trim(strings.TrimSpace(ln), `'",`)
			idx := strings.Index(strings.ToLower(clean), "forge-std/=")
			if idx == -1 {
				continue
			}
			targetRel := strings.Trim(strings.TrimSpace(clean[idx+len("forge-std/="):]), `'",`)
			if targetRel == "" || strings.Contains(targetRel, "..") {
				continue
			}
			candTest := filepath.Join(foundryDir, filepath.FromSlash(targetRel), "Test.sol")
			if info, errS := os.Stat(candTest); errS == nil && !info.IsDir() {
				return true
			}
		}
	}
	return false
}

// canCompileFoundryOffline lance un rapide pré-contrôle "forge build --offline"
// (en sautant les tests et scripts tiers) sous sandbox "nobody" avant d'appeler
// Gemini en [FUZZ IA]. Si le projet ne compile pas hors-ligne, on économise
// immédiatement 1 appel Gemini ; s'il compile, le cache Foundry est déjà chaud
// pour accélérer l'exécution des 5 000 runs d'invariants qui suit.
func canCompileFoundryOffline(ctx context.Context, foundryDir, testRelDir, sandboxUser, sandboxHome, detectedSolc string) bool {
	if foundryDir != "" && sandboxUser != "" {
		_ = os.Chmod(foundryDir, 0o777)
	}
	var extraEnv []string
	cleanTestDir := strings.Trim(testRelDir, "/")
	forgeArgs := []string{"build", "--offline", "--skip", "script/**", "--skip", "scripts/**"}
	if cleanTestDir != "" {
		forgeArgs = append(forgeArgs, "--skip", cleanTestDir+"/**")
	}
	if cleanTestDir != "test" {
		forgeArgs = append(forgeArgs, "--skip", "test/**")
	}
	if cleanTestDir != "tests" {
		forgeArgs = append(forgeArgs, "--skip", "tests/**")
	}
	if detectedSolc != "" {
		extraEnv = append(extraEnv, "SOLC_VERSION="+detectedSolc)
	}
	if solcBin := resolveLocalSolcBinary(detectedSolc); solcBin != "" {
		forgeArgs = append(forgeArgs, "--use", solcBin)
	}
	_, err := runUntrustedCommandWithTimeout(ctx, foundryDir, sandboxUser, sandboxHome, 75*time.Second, extraEnv,
		"forge", forgeArgs...)
	return err == nil
}

// runGeneratedFoundryInvariants demande à Gemini de rédiger 5 à 10 tests
// d'invariants Foundry strictement défensifs ("invariant_*") à partir du README
// et des contrats métier, puis les exécute gratuitement dans GitHub Actions avec
// "forge test --offline --fuzz-runs 5000 -vvv" sous sandbox "nobody".
// Avant tout appel Gemini, un pré-contrôle vérifie la présence de "forge-std"
// et la compilation hors-ligne ("forge build --offline") afin d'économiser 1
// appel Gemini sur les dépôts non compilables.
// Retourne (counterexamples, callsUsed, quotaExhaustedAll). Tout échec est non bloquant.
func runGeneratedFoundryInvariants(
	ctx context.Context,
	client *http.Client,
	apiKey string,
	workerModels []string,
	workspace, sandboxUser, sandboxHome, detectedSolc string,
	t BatchTargetItem,
	docsContext, slitherArchMap, solidityBundle string,
) (string, int, bool) {
	if apiKey == "" {
		return "", 0, false
	}
	if _, err := exec.LookPath("forge"); err != nil {
		return "", 0, false
	}
	foundryDir := findFoundryProjectDir(workspace)
	if foundryDir == "" {
		return "", 0, false
	}
	// Détermine le dossier de tests configuré dans foundry.toml (défaut "test")
	testRelDir := "test"
	if tomlBytes, errRead := os.ReadFile(filepath.Join(foundryDir, "foundry.toml")); errRead == nil {
		if m := foundryTestDirRegex.FindSubmatch(tomlBytes); len(m) == 2 {
			cand := strings.Trim(filepath.ToSlash(strings.TrimSpace(string(m[1]))), "/")
			if cand != "" && !strings.Contains(cand, "..") && !strings.HasPrefix(cand, "/") {
				testRelDir = cand
			}
		}
	}

	// Économie d'appels Gemini : vérifie localement que forge-std existe et que
	// les contrats du dépôt compilent hors-ligne AVANT d'appeler Gemini.
	if !hasForgeStdAvailable(foundryDir, workspace) || !canCompileFoundryOffline(ctx, foundryDir, testRelDir, sandboxUser, sandboxHome, detectedSolc) {
		log.Printf("ℹ️ [FUZZ IA] Pré-contrôle Foundry hors-ligne non satisfait (forge-std ou compilation) : appel Gemini économisé (non bloquant).")
		return "", 0, false
	}

	testAbsDir := filepath.Join(foundryDir, filepath.FromSlash(testRelDir))
	if errMk := os.MkdirAll(testAbsDir, 0o777); errMk != nil {
		return "", 0, false
	}

	foundryRelSub := "."
	if foundryDir != workspace {
		if relSub, errSub := filepath.Rel(workspace, foundryDir); errSub == nil && relSub != "." {
			foundryRelSub = filepath.ToSlash(relSub)
		}
	}

	var prompt strings.Builder
	prompt.WriteString("You are a defensive Smart Contract Verification Engineer writing Foundry invariant tests.\n")
	prompt.WriteString("Generate a single standalone Solidity test file defining 5 to 10 strictly defensive invariant tests (`function invariant_*() public view`) covering accounting conservation, solvency, share/asset bounds, and access-control invariants.\n")
	prompt.WriteString("STRICT RULES:\n")
	prompt.WriteString("1. Import `forge-std/Test.sol` and ONLY real local contract paths visible below.\n")
	prompt.WriteString("2. Deploy real contracts locally in `setUp()` and register targets with `targetContract(...)`.\n")
	prompt.WriteString("3. NEVER use `vm.ffi`, `vm.createFork`, `vm.createSelectFork`, `vm.rpcUrl`, `vm.env*`, or file I/O cheatcodes.\n")
	prompt.WriteString("4. Output ONLY raw Solidity code (no Markdown fences, no prose).\n\n")
	prompt.WriteString(fmt.Sprintf("Program: %s | Target: %s | Foundry Project Root: %s | Test File Path (relative to Foundry root): %s/ArmatureInvariants.t.sol\n",
		t.ProgramName, t.RepoFullName, foundryRelSub, testRelDir))
	if foundryRelSub != "." {
		prompt.WriteString(fmt.Sprintf("NOTE (Monorepo): Strip the `%s/` prefix from file paths below when writing Solidity imports relative to the Foundry project root.\n", foundryRelSub))
	}
	if strings.TrimSpace(docsContext) != "" {
		prompt.WriteString("\n--- PROTOCOL README & INVARIANTS ---\n")
		prompt.WriteString(truncateStr(docsContext, 10000) + "\n")
	}
	if strings.TrimSpace(slitherArchMap) != "" {
		prompt.WriteString("\n--- SLITHER CONTRACT SUMMARY ---\n")
		prompt.WriteString(truncateStr(slitherArchMap, 4000) + "\n")
	}
	prompt.WriteString("\n--- SOLIDITY CONTRACTS (EXCERPT) ---\n")
	prompt.WriteString(truncateStr(solidityBundle, 90000))

	rawCode, modelUsed, callsUsed, quotaExhausted, err := callGeminiRawWithModelChain(
		ctx, client, apiKey, workerModels, "LOW", geminiFuzzMaxOutputTokens, prompt.String(), nil, "FUZZ-GEN",
	)
	if quotaExhausted {
		log.Printf("🛑 [FUZZ IA] Quota compte/facturation Gemini épuisé sur tous les modèles : arrêt immédiat.")
		return "", callsUsed, true
	}
	if err != nil {
		log.Printf("ℹ️ [FUZZ IA] Génération d'invariants ignorée (non bloquant) : %v", err)
		return "", callsUsed, false
	}

	solCode := strings.TrimSpace(rawCode)
	if strings.HasPrefix(solCode, "```") {
		if idx := strings.Index(solCode, "\n"); idx != -1 {
			solCode = solCode[idx+1:]
		}
		solCode = strings.TrimSuffix(strings.TrimSpace(solCode), "```")
		solCode = strings.TrimSpace(solCode)
	}
	if !isSafeGeneratedInvariantSolidity(solCode) {
		log.Printf("ℹ️ [FUZZ IA] Code d'invariants généré par %s écarté par le filtre de sécurité (non bloquant).", modelUsed)
		return "", callsUsed, false
	}

	testFileName := "ArmatureInvariants.t.sol"
	testFilePath := filepath.Join(testAbsDir, testFileName)
	if errWrite := os.WriteFile(testFilePath, []byte(solCode+"\n"), 0o644); errWrite != nil {
		return "", callsUsed, false
	}
	defer os.Remove(testFilePath)
	if foundryDir != workspace && sandboxUser != "" {
		_ = os.Chmod(foundryDir, 0o777)
	}

	relMatchPath := filepath.ToSlash(filepath.Join(testRelDir, testFileName))
	var extraEnv []string
	forgeArgs := []string{"test", "--offline", "--match-path", relMatchPath, "--fuzz-runs", foundryInvariantFuzzRuns, "-vvv"}
	if detectedSolc != "" {
		extraEnv = append(extraEnv, "SOLC_VERSION="+detectedSolc)
	}
	if solcBin := resolveLocalSolcBinary(detectedSolc); solcBin != "" {
		forgeArgs = append(forgeArgs, "--use", solcBin)
	}

	out, errRun := runUntrustedCommandWithTimeout(ctx, foundryDir, sandboxUser, sandboxHome, 3*time.Minute, extraEnv,
		"forge", forgeArgs...)
	cleanOut := stripANSICodes(out)
	if errRun == nil {
		log.Printf("✅ [FUZZ IA] Invariants défensifs générés (%s) exécutés sur %s runs : aucun contre-exemple.", modelUsed, foundryInvariantFuzzRuns)
		return "", callsUsed, false
	}
	if strings.Contains(cleanOut, "[FAIL") {
		log.Printf("🔥 [FUZZ IA] Contre-exemple d'invariant reproductible détecté sur %s runs (%s) !", foundryInvariantFuzzRuns, modelUsed)
		return "Foundry AI-Generated Invariant Counterexamples (5000 runs — ZERO FALSE POSITIVE):\n" + truncateStr(cleanOut, 3500) + "\n", callsUsed, false
	}
	log.Printf("ℹ️ [FUZZ IA] Compilation des invariants générés (%s) non aboutie (non bloquant).", modelUsed)
	return "", callsUsed, false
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

// callGeminiRawWithModelChain appelle l'API Gemini en parcourant une chaîne de
// modèles ordonnée (ex. ["gemini-3.5-flash-lite", "gemini-3.1-flash-lite"] ou
// pool lourd en bypass sur contrats cœur).
//   - Sur HTTP 400 lié à "thinking" : repli immédiat sans thinkingConfig sur ce modèle.
//   - Sur HTTP 429 quota journalier : bascule immédiatement sur le modèle suivant ;
//     ne renvoie quotaExhaustedAll=true que si TOUS les modèles ont épuisé leur quota.
//   - Sur HTTP 503/502/504/429 RPM : bascule immédiatement s'il reste un modèle
//     de secours dans la chaîne, sinon réessaie après pause bornée (15s, 30s).
func callGeminiRawWithModelChain(
	ctx context.Context,
	client *http.Client,
	apiKey string,
	models []string,
	thinkingLevel string,
	maxOutputTokens int,
	prompt string,
	responseSchema map[string]any,
	passLabel string,
) (text string, modelUsed string, callsUsed int, quotaExhaustedAll bool, err error) {
	if apiKey == "" {
		return "", "", 0, false, errors.New("GEMINI_API_KEY absente dans le worker")
	}
	if len(models) == 0 {
		models = []string{defaultFallbackModel, defaultFallbackSecondary}
	}

	var (
		lastErr             error
		quotaExhaustedCount int
	)

	for mIdx, model := range models {
		reqURL := fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent", model)
		genCfg := map[string]any{
			"temperature":     0.1,
			"maxOutputTokens": maxOutputTokens,
		}
		if responseSchema != nil {
			genCfg["responseMimeType"] = "application/json"
			genCfg["responseSchema"] = responseSchema
		}
		if thinkingLevel != "" {
			genCfg["thinkingConfig"] = map[string]any{
				"thinkingLevel": thinkingLevel,
			}
		}
		bodyMap := map[string]any{
			"contents": []map[string]any{
				{"parts": []map[string]string{{"text": prompt}}},
			},
			"generationConfig": genCfg,
		}
		raw, _ := json.Marshal(bodyMap)

		hasNextModel := mIdx < len(models)-1
		maxAttempts := 1
		if !hasNextModel {
			maxAttempts = 1 + len(workerRetryBackoffs)
		}
		retriedWithoutThinkCfg := false
		var respBytes []byte

		for attempt := 0; attempt < maxAttempts; attempt++ {
			req, errReq := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(raw))
			if errReq != nil {
				return "", model, callsUsed, false, redactSecretError(errReq, apiKey)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("x-goog-api-key", apiKey)

			callsUsed++
			resp, errDo := client.Do(req)
			if errDo != nil {
				lastErr = redactSecretError(errDo, apiKey)
				if hasNextModel {
					log.Printf("⏳ [%s] Erreur réseau sur %s : bascule vers %s.", passLabel, model, models[mIdx+1])
				}
				break
			}
			b, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			resp.Body.Close()
			if readErr != nil {
				lastErr = redactSecretError(readErr, apiKey)
				break
			}

			if resp.StatusCode == http.StatusBadRequest && !retriedWithoutThinkCfg {
				if _, hasThink := genCfg["thinkingConfig"]; hasThink && strings.Contains(strings.ToLower(string(b)), "thinking") {
					retriedWithoutThinkCfg = true
					delete(genCfg, "thinkingConfig")
					raw, _ = json.Marshal(bodyMap)
					log.Printf("ℹ️ [%s] Modèle %s incompatible avec thinkingLevel : repli automatique sans thinkingConfig.", passLabel, model)
					attempt--
					continue
				}
			}

			if isGeminiAccountQuotaExhausted(resp.StatusCode, b) {
				quotaExhaustedCount++
				lastErr = redactSecretError(fmt.Errorf("%w (%s HTTP 429) : %s", errGeminiQuotaExhausted, model, truncateStr(string(b), 220)), apiKey)
				if hasNextModel {
					log.Printf("⏳ [%s] Quota épuisé sur %s (HTTP 429) : bascule immédiate sur %s.", passLabel, model, models[mIdx+1])
				}
				break
			}

			if isRetryableGeminiStatus(resp.StatusCode) {
				lastErr = redactSecretError(fmt.Errorf("Gemini %s HTTP %d : %s", model, resp.StatusCode, truncateStr(string(b), 280)), apiKey)
				if hasNextModel {
					log.Printf("⏳ [%s] HTTP %d sur %s : bascule immédiate sur %s.", passLabel, resp.StatusCode, model, models[mIdx+1])
					break
				}
				if attempt < len(workerRetryBackoffs) {
					wait := workerRetryBackoffs[attempt]
					log.Printf("⏳ [%s HTTP %d] Attente %v avant retry sur %s (%d/%d)...",
						passLabel, resp.StatusCode, wait, model, attempt+1, len(workerRetryBackoffs))
					select {
					case <-ctx.Done():
						return "", model, callsUsed, false, ctx.Err()
					case <-time.After(wait):
						continue
					}
				}
				break
			}

			if resp.StatusCode == http.StatusNotFound {
				lastErr = redactSecretError(fmt.Errorf("Gemini %s HTTP 404 (modèle introuvable/déprécié) : %s", model, truncateStr(string(b), 240)), apiKey)
				if hasNextModel {
					log.Printf("⚠️ [%s] Modèle %s introuvable (HTTP 404) : bascule immédiate sur %s.", passLabel, model, models[mIdx+1])
					break
				}
				return "", model, callsUsed, false, lastErr
			}

			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				errHTTP := fmt.Errorf("Gemini %s HTTP %d : %s", model, resp.StatusCode, truncateStr(string(b), 300))
				return "", model, callsUsed, false, redactSecretError(errHTTP, apiKey)
			}

			respBytes = b
			break
		}

		if len(respBytes) == 0 {
			continue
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
		if errDec := json.Unmarshal(respBytes, &apiResp); errDec != nil {
			lastErr = errDec
			continue
		}
		if len(apiResp.Candidates) == 0 || len(apiResp.Candidates[0].Content.Parts) == 0 {
			if br := strings.TrimSpace(apiResp.PromptFeedback.BlockReason); br != "" {
				log.Printf("⚠️ [%s] Réponse %s sans candidat (blockReason=%s).", passLabel, model, br)
			}
			return "", model, callsUsed, false, nil
		}
		finishReason := strings.TrimSpace(apiResp.Candidates[0].FinishReason)
		if strings.EqualFold(finishReason, "MAX_TOKENS") {
			log.Printf("⚠️ [%s] Réponse %s atteignant maxOutputTokens (%d).", passLabel, model, maxOutputTokens)
		}

		outText, hasNonThought := extractGeminiResponseText(apiResp.Candidates[0].Content.Parts)
		if !hasNonThought {
			lastErr = fmt.Errorf("réponse %s tronquée avant la sortie finale (finishReason=%s)", model, finishReason)
			continue
		}
		return outText, model, callsUsed, false, nil
	}

	if quotaExhaustedCount == len(models) && len(models) > 0 {
		return "", "", callsUsed, true, fmt.Errorf("%w : %v", errGeminiQuotaExhausted, lastErr)
	}
	if lastErr == nil {
		lastErr = errors.New("aucun modèle Gemini n'a répondu")
	}
	return "", "", callsUsed, false, lastErr
}

// callGeminiInvariantPass exécute la Passe 1 de l'audit Multi-Passes sur les
// cibles prioritaires (>= 95 ou diff Git). Elle lit la documentation officielle
// (README/scope), la carte d'architecture Slither (contract-summary + call-graph)
// et le code Solidity pour produire une carte compacte d'invariants & flux cross-contract.
func callGeminiInvariantPass(
	ctx context.Context,
	client *http.Client,
	apiKey string,
	models []string,
	thinkingLevel string,
	t BatchTargetItem,
	docsContext, slitherArchMap, solidityBundle string,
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
	if strings.TrimSpace(slitherArchMap) != "" {
		prompt.WriteString("\n--- SLITHER ARCHITECTURE MAP (CONTRACT SUMMARY & CALL GRAPH) ---\n")
		prompt.WriteString(truncateStr(slitherArchMap, maxSlitherArchChars) + "\n")
	}
	prompt.WriteString("\n--- SOLIDITY SOURCE CODE ---\n")
	prompt.WriteString(truncateStr(solidityBundle, maxPass1SourceBudgetChars))

	pass1Think := ""
	if thinkingLevel != "" {
		pass1Think = "LOW"
	}
	text, _, callsUsed, quotaExhausted, err := callGeminiRawWithModelChain(
		ctx, client, apiKey, models, pass1Think, geminiPass1MaxOutputTokens, prompt.String(), nil, "PASS 1",
	)
	if quotaExhausted {
		log.Printf("🛑 [PASS 1] Quota compte/facturation Gemini épuisé sur tous les modèles : arrêt immédiat.")
		return "", callsUsed, true
	}
	if err != nil || strings.TrimSpace(text) == "" {
		if err != nil {
			log.Printf("⚠️ [PASS 1] Échec non bloquant (passage direct en Passe 2) : %v", err)
		}
		return "", callsUsed, false
	}
	return truncateStr(strings.TrimSpace(text), maxInvariantMapChars), callsUsed, false
}

// callGeminiAudit exécute la Passe 2 (chasse profonde aux vulnérabilités
// critiques/élevées) sur la chaîne de modèles ordonnée (workers flash-lite ou
// bypass direct sur les 4 modèles lourds pour les contrats cœur à haute valeur).
func callGeminiAudit(
	ctx context.Context,
	client *http.Client,
	apiKey string,
	models []string,
	thinkingLevel string,
	t BatchTargetItem,
	docsContext, slitherArchMap, invariantMap, staticSignals, gitDiff, solidityBundle string,
	usedCoreBypass bool,
) ([]IncomingFinding, int, error) {
	if apiKey == "" {
		return nil, 0, errors.New("GEMINI_API_KEY absente dans le worker")
	}

	// Sur les cibles à très fort ROI (CodeHawks = 100, commits/upgrades = 100,
	// prioritaires >= 95), élève le niveau de réflexion de MEDIUM à HIGH.
	effectiveThinkingLevel := thinkingLevel
	if effectiveThinkingLevel == "MEDIUM" && t.PriorityScore >= multiPassPriorityThreshold {
		effectiveThinkingLevel = "HIGH"
	}

	var prompt strings.Builder
	prompt.WriteString("You are a senior defensive Smart Contract Security Auditor performing deep vulnerability hunting.\n")
	prompt.WriteString("Analyze the provided Solidity code for real, exploitable Medium, High, or Critical vulnerabilities, specifically targeting:\n")
	prompt.WriteString("- Violated financial invariants, share/collateral/debt accounting corruption, rounding & precision flaws\n")
	prompt.WriteString("- Cross-contract state desynchronization, multi-step state corruption, flash-loan/callback/hook reentrancy\n")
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

	if strings.TrimSpace(slitherArchMap) != "" {
		prompt.WriteString("\n--- SLITHER ARCHITECTURE MAP (CONTRACT SUMMARY & CALL GRAPH) ---\n")
		prompt.WriteString(truncateStr(slitherArchMap, maxSlitherArchChars) + "\n")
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
		prompt.WriteString("\n--- STATIC ANALYSIS & FOUNDRY 5000-RUN INVARIANT SIGNALS (SEMGREP / SLITHER / FOUNDRY) ---\n")
		prompt.WriteString(truncateStr(staticSignals, maxStaticBudgetChars) + "\n")
	}

	if strings.TrimSpace(gitDiff) != "" {
		prompt.WriteString("\n--- RECENT SOLIDITY GIT DIFF (HIGHEST PRIORITY) ---\n")
		prompt.WriteString(gitDiff + "\n")
	}

	prompt.WriteString("\n--- SOLIDITY SOURCE CODE ---\n")
	prompt.WriteString(truncateStr(solidityBundle, maxPass1SourceBudgetChars))
	prompt.WriteString("\n\nReturn ONLY a valid JSON object matching:\n")
	prompt.WriteString(`{"findings":[{"title":"Concise English title","severity":"critical|high|medium|low","category":"e.g. Reentrancy / Oracle / ERC4626","file_path":"path/File.sol","function_name":"funcName","invariant_violated":"Exact invariant broken","root_cause":"Concrete technical root cause in English","impact_summary":"Concrete financial or protocol impact in English","recommended_fix":"Defensive mitigation in English","confidence_score":0.85}]}`)
	prompt.WriteString("\nIf no concrete vulnerability is found, return {\"findings\":[]}.")

	schema := map[string]any{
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
	}

	text, modelUsed, callsUsed, _, err := callGeminiRawWithModelChain(
		ctx, client, apiKey, models, effectiveThinkingLevel, geminiMaxOutputTokens, prompt.String(), schema, "PASS 2",
	)
	if err != nil {
		return nil, callsUsed, err
	}
	if strings.TrimSpace(text) == "" {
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
		return nil, callsUsed, fmt.Errorf("JSON Gemini invalide (%s) : %w", modelUsed, err)
	}

	for i := range result.Findings {
		result.Findings[i].SourceTool = "Armature-Worker(" + modelUsed + ")"
		result.Findings[i].ConfidenceScore = normalizeConfidenceScore(result.Findings[i].ConfidenceScore)
		passPrefix := ""
		if strings.TrimSpace(invariantMap) != "" {
			passPrefix = "multi-pass+"
		}
		bypassSuffix := ""
		if usedCoreBypass {
			bypassSuffix = "+core-heavy-bypass"
		}
		if gitDiff != "" {
			result.Findings[i].PromptPass = passPrefix + "incremental-diff+positive-rag" + bypassSuffix
		} else {
			result.Findings[i].PromptPass = passPrefix + "full-scope+positive-rag" + bypassSuffix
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
//  3. Analyses statiques & fuzzing (Semgrep 22 règles, Slither détecteurs +
//     printers contract-summary/call-graph, Foundry 5 000 runs existants + IA).
//  4. Détection des contrats cœur (Vault, Pool, Router, Strategy...) promus en
//     Rang 0 + routage Heavy-First de la Passe 2 sur les 4 modèles lourds en
//     rotation (repli auto flash-lite si les 80 RPD lourds sont épuisés).
//  5. Audit Multi-Passes systématique (Passe 1 Invariants sur flash-lite +
//     Passe 2 Chasse profonde sur le pool lourd en rotation).
//  6. Extraction de l'extrait verbatim enrichi (5,5 Ko incluant structs complets).
func auditSingleTarget(ctx context.Context, client *http.Client, cfg WorkerConfig, workerModels, heavyModels []string, t BatchTargetItem) WebhookPayload {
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

	// Installe au besoin les dépendances npm Solidity (@openzeppelin, solady...)
	// avec "--ignore-scripts" sous sandbox "nobody" AVANT Slither et Foundry.
	installSolidityNodeModulesIfNeeded(ctx, workspace, cfg.SandboxUser, sandboxHome)

	// Analyses statiques & fuzzing hors-ligne exécutés AVANT la collecte du bundle
	// afin d'injecter en priorité absolue (Rang 0) tous les fichiers signalés.
	detectedSolc := detectMatchingSolcVersion(ctx, workspace)
	semgrepSig := runSemgrep(ctx, workspace, cfg.SemgrepRulesPath, cfg.SandboxUser, sandboxHome, t.ScopePaths, priorityFiles)
	slitherSig, slitherArchMap := runSlither(ctx, workspace, cfg.SandboxUser, sandboxHome, detectedSolc, t.ScopePaths, priorityFiles)
	existingFuzzSig := runFoundryInvariantFuzzing(ctx, workspace, cfg.SandboxUser, sandboxHome, detectedSolc)

	// Identification des contrats cœur manipulant directement les fonds (Vault, Pool, Router, Strategy...)
	// et promotion systématique en Rang 0 pour ne jamais les tronquer.
	coreContracts := extractCoreContractPaths(workspace, t.ScopePaths, slitherArchMap)
	for _, cp := range coreContracts {
		priorityFiles[normalizeRelPath(cp)] = true
	}

	// Routage Heavy-First par défaut en Passe 2 : les 4 modèles lourds tournent
	// en rotation selon target_id (80 RPD / 4 buckets distincts de 250K TPM),
	// avec repli automatique transparent sur flash-lite (1 020 RPD) si saturés.
	usedHeavyPool := false
	pass2Models := workerModels
	if len(heavyModels) > 0 {
		usedHeavyPool = true
		pass2Models = rotateHeavyModelChain(heavyModels, workerModels, t.TargetID)
		log.Printf("🚀 [POOL LOURD] Cible #%d (%d contrat(s) cœur) : Passe 2 sur %s (repli auto flash-lite).",
			t.TargetID, len(coreContracts), pass2Models[0])
	}

	docsContext := collectProtocolDocsContext(workspace)
	solidityBundle, fileCount := collectSolidityContext(workspace, t.ScopePaths, priorityFiles)
	if fileCount == 0 && strings.TrimSpace(gitDiff) == "" {
		log.Printf("ℹ️ Cible #%d : aucun fichier .sol de production trouvé.", t.TargetID)
		return payload
	}

	// Répartition anti-250K TPM : quand au moins 2 modèles flash-lite sont
	// disponibles (ex. 3.5-flash-lite + 3.1-flash-lite), on exécute FUZZ-GEN et
	// Passe 1 en priorité sur le 2e modèle (bucket 250K TPM distinct) afin de
	// garder les 250K TPM du modèle principal 100 % disponibles pour la Passe 2
	// (capacité effective cumulée = 500K TPM).
	auxWorkerModels := workerModels
	if len(workerModels) >= 2 {
		auxWorkerModels = buildModelChain(workerModels[1], append([]string{workerModels[0]}, workerModels[2:]...))
	}

	totalCallsUsed := 0

	// Fuzzing d'invariants générés par Gemini (5 000 runs Foundry gratuits, zéro faux positif)
	aiFuzzSig, fuzzCalls, fuzzQuotaExhausted := runGeneratedFoundryInvariants(
		ctx, client, cfg.GeminiAPIKey, auxWorkerModels,
		workspace, cfg.SandboxUser, sandboxHome, detectedSolc,
		t, docsContext, slitherArchMap, solidityBundle,
	)
	totalCallsUsed += fuzzCalls
	if fuzzQuotaExhausted {
		payload.GeminiCallsUsed = totalCallsUsed
		payload.Status = "error"
		payload.QuotaExhausted = true
		payload.ErrorMessage = truncateStr(errGeminiQuotaExhausted.Error()+" (HTTP 429 en génération d'invariants)", maxWebhookErrorChars)
		return payload
	}

	var signals strings.Builder
	// Les contre-exemples Foundry reproductibles passent tout en haut du contexte statique
	signals.WriteString(aiFuzzSig)
	signals.WriteString(existingFuzzSig)
	signals.WriteString(semgrepSig)
	signals.WriteString(slitherSig)

	// Audit Multi-Passes systématique : la Passe 1 (carte d'invariants & flux
	// cross-contract) tourne sur flash-lite (1 020 RPD, bucket 250K TPM séparé)
	// pour préparer le contexte structuré avant la Passe 2 sur le pool lourd.
	invariantMap, pass1Calls, pass1QuotaExhausted := callGeminiInvariantPass(
		ctx, client, cfg.GeminiAPIKey, auxWorkerModels, cfg.ThinkingLevel, t, docsContext, slitherArchMap, solidityBundle,
	)
	totalCallsUsed += pass1Calls
	if pass1QuotaExhausted {
		payload.GeminiCallsUsed = totalCallsUsed
		payload.Status = "error"
		payload.QuotaExhausted = true
		payload.ErrorMessage = truncateStr(errGeminiQuotaExhausted.Error()+" (HTTP 429 en Passe 1)", maxWebhookErrorChars)
		return payload
	}

	findings, pass2Calls, errAudit := callGeminiAudit(
		ctx, client, cfg.GeminiAPIKey, pass2Models, cfg.ThinkingLevel, t,
		docsContext, slitherArchMap, invariantMap, signals.String(), gitDiff, solidityBundle, usedHeavyPool,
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

	// Attache un extrait verbatim enrichi (état + structs + modificateurs + fonction)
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

	// Timeout global (35 min < timeout-minutes: 40 du runner) afin de toujours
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

	primaryModel := strings.TrimSpace(batchResp.GeminiModel)
	if primaryModel == "" {
		primaryModel = defaultFallbackModel
	}
	fallbacks := batchResp.GeminiFallbackModels
	if len(fallbacks) == 0 {
		fallbacks = []string{defaultFallbackSecondary, defaultFallbackTertiary}
	}
	workerModels := buildModelChain(primaryModel, fallbacks)
	heavyModels := buildModelChain("", batchResp.GeminiHeavyModels)
	log.Printf("⚙️ Worker %s démarré : %d cible(s), modèles=%s (pool lourd=%s).",
		cfg.WorkerID, len(batchResp.Targets), strings.Join(workerModels, "->"), strings.Join(heavyModels, ","))

	stopBatchReason := ""
	stopBatchQuota := false

	for idx, target := range batchResp.Targets {
		// Si une cible précédente du lot a épuisé le quota Gemini ou s'il reste
		// moins de 4 minutes avant la fin du timeout global (pour cible #2/#3),
		// on libère proprement les cibles restantes en erreur transitoire
		// ("context deadline exceeded" / "timeout global du lot" -> 0 pénalité).
		lowRemaining := false
		if idx > 0 {
			if dl, hasDL := ctx.Deadline(); hasDL && time.Until(dl) < minRemainingForNextTarget {
				lowRemaining = true
			}
		}
		if stopBatchReason != "" || ctx.Err() != nil || lowRemaining {
			reason := stopBatchReason
			if reason == "" {
				reason = "timeout global du lot atteint avant démarrage de cette cible (context deadline exceeded, réessai auto sans pénalité)"
			}
			relPayload := WebhookPayload{
				BatchUID:       cfg.BatchUID,
				TargetID:       target.TargetID,
				Status:         "error",
				QuotaExhausted: stopBatchQuota,
				ErrorMessage:   truncateStr(reason, maxWebhookErrorChars),
				Findings:       []IncomingFinding{},
			}
			sendCtx, sendCancel := context.WithTimeout(context.Background(), 30*time.Second)
			_ = signedPostJSON(sendCtx, client, cfg.VPSAPIURL+"/api/webhook", cfg.WebhookSecret, relPayload, nil)
			sendCancel()
			log.Printf("↩️ Cible #%d libérée proprement (%s).", target.TargetID, reason)
			continue
		}

		// Pause douce anti-RPM entre deux cibles consécutives du lot
		if idx > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(interTargetDelay):
			}
		}

		// Logs volontairement anonymisés par défaut sur dépôt public :
		// ni nom de dépôt ni nombre de constats ne sont exposés publiquement.
		if cfg.VerboseLogs {
			log.Printf("🔍 Audit cible #%d : %s (%s, score=%d, catégorie=%s, %d motifs Positive RAG).",
				target.TargetID, target.RepoFullName, target.Platform, target.PriorityScore,
				target.ProtocolCategory, len(target.PositivePatterns))
		} else {
			log.Printf("🔍 Audit cible #%d démarré (source=%s).", target.TargetID, target.SourceType)
		}

		webhookPayload := auditSingleTarget(ctx, client, cfg, workerModels, heavyModels, target)
		if webhookPayload.QuotaExhausted {
			stopBatchQuota = true
			stopBatchReason = "HTTP 429 quota quotidien Gemini épuisé sur une cible précédente du lot (réessai auto sans pénalité)"
		}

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
