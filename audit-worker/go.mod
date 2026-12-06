// ==============================================================================
// ARMATURE V0.1 — PIPELINE D'AUDIT AUTOMATISÉ DE SMART CONTRACTS
// Fichier : armature-public/audit-worker/go.mod
// ==============================================================================
// STANDARD DE DOCUMENTATION POUR UN NOVICE :
// Ce fichier définit l'identité du module Go du « Worker d'Audit 4-vCPU »
// ("audit_runner.go") qui s'exécute gratuitement dans GitHub Actions sur votre
// dépôt PUBLIC ("armature-public").
//
// CHOIX D'ARCHITECTURE VOLONTAIREMENT ZÉRO-DÉPENDANCE :
//   - Version du langage : Go 1.27.4 (alignée sur le workflow audit-scan.yml
//     et sur l'Orchestrateur Central du VPS-1).
//   - Dépendances externes : AUCUNE (100 % bibliothèque standard de Go).
//   - Conséquence pratique : aucun fichier "go.sum" n'est nécessaire dans
//     "armature-public", la compilation dans GitHub Actions prend moins de
//     2 secondes et la surface d'attaque "supply chain" est réduite à zéro.
// ==============================================================================

module armature-audit-worker

go 1.27.0
