# Audit de sécurité de Crypt

## Contre-vérification du 10 décembre 2026

**Le défaut principal est confirmé et corrigé.** Le binaire 1.0.0 de `dist/` a chiffré un fichier d’essai avec un BOM en tête du mot de passe. Le même texte sans BOM a échoué au déchiffrement. La version 1.0.1 retire exactement un BOM sur stdin et récupère également cet ancien fichier quand on lui envoie deux BOM successifs. Dans l’autre sens, la 1.0.0 a déchiffré le fichier produit par la 1.0.1 avec le mot de passe attendu. Le format sur disque reste en version 1.

| ID | Verdict sur le commit `3f1d91c` | Correctif ou limite après intervention |
|---|---|---|
| SEC-001 | Confirmé pour les flux qui contiennent effectivement un BOM. L’encodage du pipe dépend du producteur. | BOM, LF et CRLF gérés dans la limite de 4 096 octets utiles. Espaces et formes Unicode préservés pour la compatibilité. |
| SEC-002 | Confirmé. La somme du binaire est dans l’archive et celle de l’archive est fournie à côté. Une substitution des deux échappe à ces contrôles. | Le workflow de tag atteste les archives dans une tâche dédiée. Le README donne la vérification du dépôt, du workflow et du tag. La première attestation réelle reste à vérifier sur GitHub. |
| SEC-003 | AES-GCM ne fournit pas d’engagement de clé. Le CLI local ne présente aucun service distant de déchiffrement. | Limite documentée dans `SECURITY.md`. Une éventuelle v2 demanderait une conception cryptographique et une revue distinctes. |
| SEC-004 | Les mots de passe courts sont acceptés. Les timings du CLI ne mesurent pas la capacité d’un attaquant. | Avertissement non bloquant sous 12 caractères au chiffrement. Le profil v1 utilise une voie. Le second profil de la RFC en utilise quatre, avec la même mémoire et le même nombre de passes. [RFC 9106, § 4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4) |
| SEC-005 | Confirmé sur l’ancien exécutable local. Le champ PE vaut `0x8160` et le chemin local du registre Cargo est présent. La reproductibilité restait indéterminée. | Rust 1.100.1 épinglé, débordements vérifiés, chemins remappés et contrôlés sur le binaire distribuable. CFG activé sur la cible Windows MSVC et vérifié par le script après édition de liens. |
| SEC-006 | Confirmé pour les arguments et le tampon standard. Un relevé exhaustif de la mémoire manque. | Lecture du pipe dans un tampon à effacement automatique, protection de l’argument dès la sortie du parseur, limite des fichiers core à zéro sur Unix et processus non dumpable sur Linux. Le shell, les arguments du processus, le swap et les collecteurs externes peuvent garder des copies. |
| SEC-007 | Confirmé pour les temporaires nommés sur NTFS dans la version initiale. | Le temporaire en clair reçoit une DACL protégée à la création. Lecture et écriture concurrentes bloquées par Windows. Le fichier publié conserve les droits du propriétaire et de SYSTEM. Les volumes dépourvus d’ACL et les dossiers où un tiers peut remplacer les entrées exigent toujours une destination de confiance. |
| SEC-008 | Absence de synchronisation du répertoire Unix et de traitement de la seconde interruption confirmée. L’affirmation générale sur FAT/exFAT dépend de l’OS et du système de fichiers. | Synchronisation du répertoire après publication sur Unix. Une deuxième interruption force la sortie avec le code 130 et peut laisser un temporaire. Certaines publications peuvent encore échouer faute de primitive sans écrasement. |
| SEC-009 | Confirmé par lecture des workflows initiaux. | Contrôles RustSec et cargo-deny avant release et chaque semaine, Dependabot pour Cargo et Actions, délais maximaux et désactivation de la persistance des identifiants de checkout. |

### Vérifications après correction

- **Windows x64** — version corrective 1.0.1 compilée avec MinGW. Les 12 tests Cargo (7 unitaires et 5 d’intégration) couvrent le BOM, les bornes, un vecteur v1 calculé avec Node.js/OpenSSL, l’intégrité des enregistrements, la publication concurrente, les permissions NTFS et l’annulation. Le contrôle de l’ACL du fichier restauré donne `D:P(A;;FA;;;OW)(A;;FA;;;SY)`. Les appels Win32 nécessaires à la création avec ACL sont isolés dans `src/windows_output.rs`. Le reste du projet applicatif interdit le Rust `unsafe`.
- **Console Windows** — un événement Ctrl+Pause dans un groupe de processus isolé a déclenché l’annulation avec le code 1. Deux événements pendant la dérivation ont donné le code 130. Seule la source subsistait dans ces deux essais.
- **Construction et dépendances** — formatage et Clippy strict contrôlés. Les cibles Windows MSVC, Linux x64 et macOS ARM64 ont également été vérifiées par compilation croisée avec Clippy. La release Windows GNU passe le contrôle des chemins. RustSec a chargé 1 631 avis pour 87 paquets sans vulnérabilité signalée. cargo-deny accepte les licences et les sources et signale les doubles versions de `windows-sys` et `windows-link`. actionlint valide les workflows.
- **Windows MSVC** — les tests passent également avec le SDK local et `rust-lld` lorsque le CRT statique est utilisé sans CFG. La combinaison CRT statique et CFG a causé un arrêt au lancement (`0xC0000409`) avec ce même linker, y compris sur un programme Rust minimal. Le script de release contrôle désormais aussi le démarrage du binaire. La CI valide la configuration de distribution avec le linker Microsoft.
- **Périmètre restant** — la signature Authenticode, la reproductibilité bit à bit et le comportement lors d’une coupure électrique n’ont pas été établis.

La note historique de 81,5/100 exprime le jugement de l’audit initial. Elle ne mesure ni le risque résiduel après correction ni l’absence de vulnérabilités.

<details>
<summary>Rapport initial sur Crypt 1.0.0, avec rectifications factuelles</summary>

Les sections 1 à 15 décrivent le commit `3f1d91c` avant les correctifs. Les résultats postérieurs figurent ci-dessus.

## 1. Résumé exécutif

Aucune vulnérabilité critique ou haute n'a été trouvée. La construction cryptographique est saine et le code du projet est du Rust sans `unsafe`. Un défaut confirmé de gravité moyenne peut cependant rendre un fichier indéchiffrable avec le mot de passe que l'utilisateur croit avoir utilisé.

- **Défaut principal (SEC-001)** : `--password-stdin` ne retire pas le BOM UTF-8. Si le producteur envoie un BOM, le fichier est chiffré avec `BOM + mot de passe`, sans avertissement. Windows PowerShell 5.1 utilise `$OutputEncoding` pour ses pipes vers les programmes natifs. [Documentation PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding)
- **Faiblesses secondaires** : chaîne de distribution sans signature ni provenance, durcissement du binaire incomplet, AES-GCM sans engagement de clé, aucune exigence de force sur le mot de passe.
- **Limite importante** : le projet n'a pas pu être recompilé sur cette machine (aucun linker MSVC). Clippy n'a donc pas tourné, et les tests ont été lancés depuis des binaires de test compilés le 09/12, dont les dates sont cohérentes avec les sources du commit.

Aucun fichier suivi du dépôt n'a été modifié. Les tentatives de compilation n'ont écrit que dans `target/` (ignoré par git).

## 2. Architecture et surface d'attaque

Crypt est un CLI local mono-fichier de 438 lignes de Rust, sans réseau, sans API, sans base de données et sans désérialisation complexe.

| Module | Rôle |
|---|---|
| `src/main.rs` | Arguments clap, orchestration, barre de progression, gestionnaire Ctrl+C |
| `src/password.rs` | Mot de passe : argument `-p`, ligne sur stdin, ou invite masquée (rpassword) |
| `src/format.rs` | En-tête de 55 octets, Argon2id vers clé AES-256 |
| `src/files.rs` | Ouverture de la source, flux STREAM-BE32 par blocs de 1 Mio, fichier temporaire puis publication sans écrasement |

**Flux de données** : source → lecture de l'en-tête (validé strictement avant la dérivation de clé) → Argon2id → AES-256-GCM par enregistrement, avec l'en-tête complet en données associées → fichier temporaire `.crypt-*` dans le dossier de sortie → `sync_all` → `persist_noclobber`.

**Frontières de confiance** :
- Les octets de l’en-tête et des enregistrements à déchiffrer peuvent provenir d’un tiers. Les chemins et le répertoire de travail peuvent aussi subir des modifications concurrentes.
- Le dossier de sortie peut être partagé avec d'autres utilisateurs locaux.
- La ligne de commande et stdin transportent le mot de passe.
- La chaîne de build et de distribution (crates.io, GitHub Actions) conditionne le binaire livré.

**Catégories non applicables** : injection SQL, SSRF, XSS, CSRF, IDOR, TLS, sessions, injection de commandes (aucun `Command` hors tests), ReDoS (aucune regex), Docker (aucun fichier).

## 3. Modèle de menaces (STRIDE)

| Menace | Scénario réel | État |
|---|---|---|
| Spoofing | Binaire de release substitué ; fichier `.enc` forgé par quelqu'un qui connaît le mot de passe | Artefacts non signés (SEC-002) ; second point documenté dans `SECURITY.md` |
| Tampering | Modification, réordonnancement ou troncature du chiffré | Couvert : tag par enregistrement, index, drapeau final, en-tête en données associées, taille vérifiée. Testé dans `tests/cli.rs:79` |
| Tampering | Échange de deux `.enc` chiffrés avec le même mot de passe, ou rejeu d'une ancienne version | Non couvert par conception (nom non authentifié), documenté |
| Repudiation | Sans objet (aucun journal, aucune identité) | N/A |
| Information disclosure | Force brute hors ligne ; `-p` visible dans les arguments ; temporaire en clair ; swap et dumps | Partiel (SEC-004, 006, 007) |
| Denial of service | En-tête hostile | Couvert : paramètres Argon2 fixes, taille bornée à 64 Gio et recoupée avec la taille réelle |
| Elevation of privilege | Aucun privilège, aucun `unsafe`, aucune exécution de contenu | Rien trouvé |

## 4. Score global

| Catégorie | Poids | Note | Justification |
|---|---:|---:|---|
| Sécurité mémoire | 15 % | 95 | Aucun `unsafe`, FFI, `transmute` ni `MaybeUninit` dans le projet. Le code `unsafe` des dépendances n'a pas été audité. |
| Sécurité applicative | 15 % | 82 | Gestion des fichiers soignée (sans écrasement, liens symboliques, FIFO) ; SEC-001 confirmé. |
| Authentification / autorisation | 10 % | N/A | Aucun système d'authentification ; le mot de passe est traité en cryptographie. |
| Cryptographie | 10 % | 85 | Construction correcte ; pas d'engagement de clé, aucune exigence de force, KDF fixe modeste. |
| Dépendances et supply chain | 15 % | 68 | Lockfile, `--locked`, actions épinglées par SHA (vérifiées), `cargo audit` propre ; mais ni signature, ni provenance, ni toolchain épinglée. |
| Gestion des erreurs | 5 % | 90 | Tout passe par `Result` ; les deux `unwrap()` hors tests sont infaillibles (`format.rs:47`, `:72`). |
| Concurrence | 10 % | 90 | Un seul `AtomicBool` partagé avec le gestionnaire de signal ; aucun verrou. |
| Infrastructure / configuration | 10 % | 72 | Permissions CI minimales ; `overflow-checks` absent, chemins locaux dans le binaire, CFG absent. |
| Résistance au DoS | 5 % | 88 | Allocations bornées (64 Mio + 1 Mio), aucun panic atteignable trouvé. |
| Tests de sécurité | 5 % | 60 | Bons tests négatifs ; ni fuzzing, ni vecteurs de référence, ni tests de propriétés. |

**Note pondérée normalisée (sur 90 %) : 81,5 / 100, soit « Acceptable, améliorations nécessaires ».**

Confiance : élevée sur le code du projet, moyenne sur les dépendances. Couverture : 100 % des fichiers suivis par git ; lecture ciblée de 5 crates sur 87.

## 5. Tableau des vulnérabilités

| ID | Titre | Sévérité | Statut |
|---|---|---|---|
| SEC-001 | BOM UTF-8 et normalisation Unicode non gérés pour le mot de passe | Medium | Confirmé |
| SEC-002 | Artefacts de release sans signature ni provenance | Low | Confirmé |
| SEC-003 | AES-GCM sans engagement de clé (oracle de partitionnement) | Low | Potentiel |
| SEC-004 | Mots de passe faibles acceptés, KDF fixe | Low | Confirmé |
| SEC-005 | Durcissement du build incomplet | Low | Confirmé (reproductibilité non vérifiée) |
| SEC-006 | Copies résiduelles du mot de passe en mémoire | Low | Confirmé par lecture du code |
| SEC-007 | Temporaire en clair hérité des ACL sous Windows | Low | Confirmé, documenté |
| SEC-008 | Durabilité et annulation incomplètes | Informational | Confirmé par lecture |
| SEC-009 | Lacunes CI | Informational | Confirmé |

Le rapport utilise des sévérités qualitatives. Aucune évaluation CVSS formelle n’a été réalisée.

## 6. Analyse détaillée

### SEC-001 — BOM UTF-8 non géré sur `--password-stdin`

- **Sévérité** : Medium. **Confiance** : élevée. **CWE** : CWE-176. **CVE** : aucune.
- **Emplacement** : `src/password.rs:26-38`, fonction `from_line`.
- **Extrait** :
  ```rust
  if bytes.last() == Some(&b'\n') { bytes.pop(); ... }
  validate(bytes)
  ```
- **Description** : seule la fin de ligne est retirée. Un BOM `EF BB BF` en tête devient une partie du mot de passe.
- **Cause racine** : les octets de stdin sont pris tels quels, et ce mode ne demande aucune confirmation.
- **Conditions** : Windows PowerShell 5.1 avec `$OutputEncoding` en UTF-8 avec BOM (c'était le cas de l'environnement de test). PowerShell 7, visé par l'exemple du README, n'envoie pas de BOM.
- **Test de validation (exécuté)** : `"asciipass" | crypt.exe -q -f plain.bin -o a.enc --password-stdin`, puis déchiffrement avec `-p "asciipass"` : échec (exit 1). Avec `-p (BOM + "asciipass")` : succès.
- **Impact réel** : risque de perte d’accès si l’utilisateur supprime la source et ignore les octets réellement fournis. Le fichier chiffré demeure intact et récupérable avec ces octets.
- **Variante confirmée** : un mot de passe en forme NFC (`café` précomposé) ne déchiffre pas un fichier chiffré avec la forme NFD, cas typique entre macOS et Windows.
- **Protection existante** : le README (ligne 52) demande « UTF-8 sans BOM », mais le programme ne le vérifie pas.
- **Solution** : retirer le BOM en tête, ou le refuser avec une erreur explicite. Envisager une normalisation NFC dans un format v2.
- **Code proposé** :
  ```rust
  const BOM: &[u8] = b"\xEF\xBB\xBF";
  let mut bytes = Zeroizing::new(Vec::with_capacity(MAX + 6));
  reader.take((MAX + 6) as u64).read_until(b'\n', &mut bytes)?;
  if bytes.starts_with(BOM) {
      bytes.drain(..BOM.len());
  }
  ```
  La lecture passe à `MAX + 6` pour détecter les dépassements. Retirer un préfixe avec `Vec::drain` déplace les octets dans l’allocation existante. `Zeroizing<Vec<u8>>` efface toute la capacité à sa destruction. Un ancien secret préfixé par un BOM reste récupérable via stdin avec deux BOM en tête.
- **Test de régression** : `assert_eq!(&**from_line(&b"\xEF\xBB\xBFabc\r\n"[..]).unwrap(), b"abc");`
- **Priorité** : 1.

### SEC-002 — Artefacts sans signature ni provenance

- **Sévérité** : Low. **CWE** : CWE-494, CWE-345.
- **Emplacement** : `.github/workflows/release.yml:36-65`, `README.md:7-11`.
- **Description** : `SHA256SUMS.txt` est placé dans la même archive que le binaire. La vérification décrite au README détecte une corruption, pas une substitution : qui remplace le binaire remplace aussi la somme. Le binaire local n'a pas de signature Authenticode (`NotSigned`, vérifié).
- **Conditions** : compromission du compte GitHub, de la release manuelle ou du canal de téléchargement.
- **Impact** : distribution d'un binaire piégé qui reçoit les mots de passe.
- **Solution** : attestation de provenance (`actions/attest-build-provenance`), signature Sigstore ou minisign avec clé publiée hors du dépôt, signature Authenticode pour Windows.
- **Priorité** : 2.

### SEC-003 — AES-GCM sans engagement de clé

- **Sévérité** : Low. **Statut** : potentiel, non démontré. **CWE** : CWE-327.
- **Emplacement** : `src/format.rs:57-69` ; conception du format v1.
- **Description** : AES-GCM n'engage pas la clé. Un attaquant peut fabriquer un chiffré qui s'authentifie sous plusieurs clés candidates. Comme le sel est dans l'en-tête, il peut être choisi par l'attaquant pour précalculer les clés d'une liste de mots de passe.
- **Conditions** : Crypt doit servir d'oracle, c'est-à-dire qu'un système automatisé déchiffre des fichiers fournis par l'attaquant avec le mot de passe de la victime et que le succès ou l'échec soit observable. Hors de ce cas, pas d'impact pratique.
- **Piste pour un format v2** : choisir une construction d’engagement de clé éprouvée et faire revoir le format avant toute migration.
- **Priorité** : 4.

### SEC-004 — Mots de passe faibles acceptés, KDF fixe

- **Sévérité** : Low. **CWE** : CWE-521, CWE-916.
- **Emplacement** : `src/password.rs:8-12`, `src/format.rs:10-12`.
- **Description** : `validate` ne refuse que le vide et plus de 4096 octets ; un mot de passe d'un caractère est accepté (testé). Argon2id est fixé à 64 Mio, 3 passes, 1 voie.
- **Mesure initiale** : 132, 110 et 110 ms pour trois déchiffrements complets d’un petit fichier sur ce poste. Ce temps inclut le démarrage du CLI, les entrées-sorties et la dérivation. Le débit d’un attaquant optimisé reste inconnu.
- **Impact** : un mot de passe facile à deviner reste vulnérable aux essais hors ligne. La v1 utilise 64 Mio, trois passes et une voie. Le second profil recommandé utilise quatre voies. [RFC 9106, § 4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4)
- **Solution** : avertir sous un seuil de longueur ; prévoir en v2 des paramètres stockés et bornés par une plage autorisée.
- **Priorité** : 3.

### SEC-005 — Durcissement du build

- **Sévérité** : Low. **CWE** : CWE-693.
- **Emplacement** : `Cargo.toml:29-33`, `.cargo/config.toml`.
- **Constats sur `dist/crypt.exe`** :
  - ASLR haute entropie et NX actifs ; **Control Flow Guard absent** (`DllCharacteristics=0x8160`).
  - Le binaire contient le chemin absolu du registre Cargo sous le profil Windows (52 occurrences), ce qui expose le nom du compte de compilation.
  - `overflow-checks` n'est pas activé en release. Aucun dépassement atteignable n'a été trouvé (`files.rs:109-115` est borné) : c'est de la défense en profondeur.
  - Aucune toolchain épinglée (`rust-toolchain.toml` absent, `stable` flottant en CI).
- **Reproductibilité** : deux builds release locaux (16:24 et 16:30 le 09/12) ont des empreintes différentes. Les options de build étaient-elles identiques ? Non vérifié.
- **Solution** :
  ```toml
  [profile.release]
  overflow-checks = true
  ```
  et `-C control-flow-guard` dans les `rustflags` Windows ; pour retirer les chemins, `--remap-path-prefix` (ou `trim-paths` si disponible sur la toolchain retenue).
- **Priorité** : 3.

### SEC-006 — Copies résiduelles du mot de passe

- **Sévérité** : Low. **CWE** : CWE-316, CWE-214.
- **Emplacement** : `src/main.rs:28` et `:102`, `src/password.rs:44`.
- **Description** : la valeur finale est enveloppée dans `Zeroizing`, mais des copies subsistent : arguments du processus et structures internes de clap pour `-p`, tampon interne de `io::stdin()` pour `--password-stdin`. Rien n'empêche le swap ni les core dumps (pas de `mlock`, pas de désactivation des dumps).
- **Conditions** : attaquant capable de lire la mémoire du processus, un dump ou le swap.
- **Protection existante** : avertissement à l'exécution pour `-p` et mention dans `SECURITY.md`.
- **Solution** : désactiver les core dumps sous Unix, envisager de retirer `-p`.
- **Priorité** : 4.

### SEC-007 — Temporaire en clair sous Windows

- **Sévérité** : Low. **CWE** : CWE-377, CWE-459.
- **Emplacement** : `src/files.rs:96-99`.
- **Description** : sous Unix, le temporaire est créé en `0600`. Sous Windows, il hérite des ACL du dossier (observé : toutes les entrées de la sortie sont héritées) ; il est lisible et modifiable pendant l'opération par tout compte autorisé sur le dossier. Un arrêt brutal laisse un `.crypt-*` en clair.
- **Impact** : limité, car la sortie finale porte les mêmes ACL. L'attaquant y gagne la fenêtre temporelle et les restes après crash.
- **Protection existante** : seuls des blocs authentifiés atteignent le disque, et la taille est vérifiée avant tout déchiffrement. Documenté dans `SECURITY.md`.
- **Solution** : poser une ACL restreinte au propriétaire à la création du temporaire ; nettoyer les `.crypt-*` orphelins sur demande.
- **Priorité** : 4.

### SEC-008 et SEC-009 — Informational

- **SEC-008** :
  - Pas de `fsync` du dossier parent après le renommage sous Unix (`files.rs:136-140`) ; une coupure de courant peut perdre une publication annoncée comme réussie.
  - Sur Unix, la publication peut échouer tardivement si le système de fichiers ne fournit aucune des primitives utilisées par `tempfile`. Sous Windows, `tempfile` utilise `MoveFileExW`. Aucun essai FAT/exFAT ne justifie de généraliser à ces volumes.
  - Un second Ctrl+C ne force pas l'arrêt si une E/S est bloquée (`main.rs:65`).
- **SEC-009** :
  - `cargo audit` ne tourne que sur push et PR, sans planification.
  - Pas de `cargo deny`, pas de Dependabot.
  - Le workflow de release ne relance pas l'audit.
  - `persist-credentials: false` absent sur `actions/checkout`.

## 7. Points forts

- Validation stricte de l'en-tête avant Argon2 : un fichier hostile ne peut pas choisir le coût de la dérivation (`format.rs:34-55`).
- Le sel et le préfixe de nonce sont tirés à chaque chiffrement. La sécurité dépend de la qualité de cet aléa et de l’unicité du nonce sous une même clé. La bibliothèque gère les compteurs STREAM.
- Le tag est vérifié avant tout déchiffrement (lu dans aes-gcm 0.11.1, `decrypt_inout_detached`, avec comparaison `ct_eq`).
- Publication atomique sans écrasement, course testée dans `files.rs:170`.
- Source ouverte en `O_NONBLOCK` puis contrôle `is_file` (pas de blocage sur FIFO) ; partage en lecture seule sous Windows.
- Clé, espace de travail Argon2 et tampon de données effacés ; le chiffreur AES s'efface à la destruction (feature `zeroize` vérifiée dans les sources).
- Actions épinglées par SHA correspondant aux tags `v7.0.1` et `v7.0.2` (vérifié par `git ls-remote`), permissions `contents: read`, variables de matrice passées par l'environnement.
- La recherche par motifs de l’audit initial n’a signalé aucun secret dans l’unique commit examiné.

## 8. Faiblesses architecturales

- Le format v1 fixe les paramètres KDF et la suite cryptographique. Modifier ces champs exige un mécanisme de versionnement. La politique de lecture du mot de passe appartient au CLI et doit préserver la récupération des fichiers existants.
- Le nom et les métadonnées du fichier ne sont pas authentifiés.
- La compatibilité du format dépend du comportement de crates RustCrypto récentes (aes-gcm 0.11, argon2 0.6, aead-stream 0.6) sans vecteur de test figé pour la garantir.

## 9. Résultats des outils

| Outil | Résultat |
|---|---|
| `cargo audit` | Exécuté : 0 vulnérabilité (exit 0), 87 crates, 1631 avis chargés |
| `cargo fmt --check` | Exécuté : conforme |
| `cargo tree` | Exécuté : `windows-sys` et `windows-link` en double version |
| Tests unitaires et intégration | 8/8 réussis, depuis les binaires précompilés (non recompilés) |
| `cargo clippy` | **Non exécuté** : échec de l'édition de liens (linker MSVC et SDK Windows absents) |
| `cargo test` (recompilation) | **Non exécuté** : même cause |
| Inventaire manuel | 11 scripts `build.rs` dans le lockfile (non lus ligne à ligne), 3 crates de macros procédurales ; aucune dépendance Git |
| `cargo deny`, `geiger`, `outdated`, `fuzz`, Miri, Semgrep, Gitleaks, Trivy, ASan, TSan | **Non exécutés** : non installés (Miri exige nightly) |

## 10. Plan de remédiation

1. Corriger SEC-001 et ajouter le test de régression.
2. Signer les artefacts et publier une attestation de provenance (SEC-002).
3. Durcir le build : CFG, `overflow-checks`, suppression des chemins, toolchain épinglée (SEC-005).
4. Avertir sur les mots de passe courts (SEC-004).
5. Ajouter un vecteur de test figé (mot de passe, sel et préfixe fixes, octets attendus).
6. Planifier `cargo audit` chaque semaine et ajouter `cargo deny`.
7. Concevoir le format v2 : engagement de clé, paramètres KDF bornés, normalisation NFC.

## 11. Recommandations de hardening

- `fsync` du dossier parent après publication sous Unix.
- Désactivation des core dumps et `mlock` de la clé sous Unix.
- Réduire les features de clap et d'indicatif pour diminuer le code embarqué.
- `timeout-minutes` et `persist-credentials: false` dans les workflows.

## 12. Tests de sécurité manquants

- Fuzzing de `Header::parse` et du chemin de déchiffrement complet (`cargo fuzz`).
- Tests de propriétés sur les tailles limites : 0, 1 Mio ± 1, multiples exacts.
- Vecteur de référence du format.
- Tests des permissions `0600` sous Unix, du refus des liens symboliques en sortie et de l'annulation par signal réel.
- Test BOM et CRLF sur stdin.

## 13. Limites et couverture

- **Lu intégralement** : tous les fichiers suivis par git, y compris workflows et documentation.
- **Lu partiellement** : aead-stream, aes-gcm, aes, rpassword, tempfile. Les 82 autres crates n'ont pas été relues.
- **Non vérifié** :
  - Comportement réel sous Linux et macOS (analyse par lecture seule).
  - Clippy et recompilation complète.
  - Reproductibilité du build.
  - Annulation par Ctrl+C en conditions réelles.
  - Oracle de partitionnement (non démontré).
  - Statut d'audit indépendant des crates RustCrypto utilisées.
- **Incident de test** : un essai d'invite sans terminal est resté bloqué en attente de saisie ; le processus a été arrêté et le dossier temporaire de test supprimé.

## 14. Risque résiduel

- **Faible** pour un usage personnel avec un mot de passe long, sur une machine de confiance, avec saisie interactive.
- **Modéré** pour une automatisation via pipe sous Windows PowerShell 5.1 tant que SEC-001 n'est pas corrigé.
- **Modéré** pour une diffusion publique de binaires tant qu'ils ne sont pas signés.

L'absence de vulnérabilité grave détectée ne prouve pas son absence, en particulier dans les dépendances.

## 15. Verdict

**Apte à un usage comme outil CLI local, sous réserve de corriger SEC-001 avant toute automatisation par pipe.** Déconseillé en l'état : le déchiffrement automatique de fichiers non fiables (SEC-003) et la publication de binaires sans signature ni provenance (SEC-002).

</details>
