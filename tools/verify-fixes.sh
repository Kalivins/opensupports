#!/usr/bin/env bash
# Sondes de verification OpenSupports v4.11.0
# Rejoue les trois vulnerabilites publiques sur une instance locale jetable et
# imprime, pour chacune, un verdict VULNERABLE / CORRIGE.
#
#   CVE-2025-10692  injection SQL non parametree  (departmentId)
#   CVE-2023-48031  televersement de fichier a extension dangereuse (.bat)
#   CVE-2025-10695  SSRF non authentifiee via les diagnostics SMTP/IMAP
#
# Usage : bash verify-fixes.sh [url]  (defaut http://localhost:8080, le port publie
#         par `cd server && make run`)
# Prerequis : la pile docker de tests tourne (conteneur mysql nomme opensupports-db).

set -u
API=${1:-http://localhost:8080}
STAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)

ADMJAR=$(mktemp); CLIJAR=$(mktemp)

# post <jar> <path> <body-urlencoded>
post() { curl -s -m 30 -b "$1" -c "$1" -X POST "$API$2" -d "$3"; }
db()   { docker exec opensupports-db mysql -u root -N -B -e "$1" 2>/dev/null | tr -d '\r'; }

# login <jar> <body> -> "userId token phpsessid" (le cookie de session est ecrit dans <jar>)
login() {
    local jar=$1 r uid tok sid
    r=$(curl -s -m 30 -b "$jar" -c "$jar" -X POST "$API/user/login" -d "$2")
    uid=$(echo "$r" | sed -n 's/.*"userId":"\{0,1\}\([0-9]*\).*/\1/p')
    tok=$(echo "$r" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
    sid=$(grep -i phpsessid "$jar" | awk '{print $NF}')
    echo "$uid $tok $sid"
}

echo "=== Sondes OpenSupports — $STAMP — $API"

# Etat transactionnel remis a zero pour un run deterministe. Les comptes staff et la
# configuration sont conserves ; seuls tickets, utilisateurs et sessions sont purges.
db "USE development;
    DELETE FROM ticket; DELETE FROM ticketevent; DELETE FROM ticket_user; DELETE FROM staff_ticket;
    DELETE FROM user;   DELETE FROM sessioncookie; DELETE FROM supervisedrelation; DELETE FROM supervisedrelation_user;"

# --- jeu de donnees minimal : un utilisateur regulier + deux tickets ouverts ---
read AUID ATOK ASID <<< "$(login "$ADMJAR" "email=admin@opensupports.com&password=admin22&staff=true")"
echo "session staff : userId=$AUID"

curl -s -m 30 -b "$CLIJAR" -c "$CLIJAR" -X POST "$API/user/signup" \
     -d "name=Client Test&email=client@example.test&password=clientpass" > /dev/null
read CUID CTOK CSID <<< "$(login "$CLIJAR" "email=client@example.test&password=clientpass")"
CCSRF="csrf_userid=$CUID&csrf_token=$CTOK"
post "$CLIJAR" /ticket/create "$CCSRF&title=Premier ticket&content=contenu du premier ticket de test&language=en&departmentId=1" > /dev/null
post "$CLIJAR" /ticket/create "$CCSRF&title=Second ticket&content=contenu du second ticket de test&language=en&departmentId=1" > /dev/null
echo "tickets crees : $(db "select count(*) from development.ticket")"

# ============================================================================
# SONDE 1 — CVE-2025-10692 : injection SQL sur departmentId
# ============================================================================
echo
echo "--- SONDE 1  CVE-2025-10692  injection SQL  POST /staff/get-new-tickets"
SCSRF="csrf_userid=$AUID&csrf_token=$ATOK"
N_SAIN=$(post "$ADMJAR" /staff/get-new-tickets "$SCSRF&page=1&departmentId=999999"          | grep -o '"ticketNumber"' | wc -l)
N_INJ=$(post  "$ADMJAR" /staff/get-new-tickets "$SCSRF&page=1&departmentId=999999 OR 1=1"   | grep -o '"ticketNumber"' | wc -l)
echo "departmentId=999999            -> $N_SAIN ticket(s)"
echo "departmentId=999999 OR 1=1     -> $N_INJ ticket(s)"
if [ "$N_INJ" -gt "$N_SAIN" ]; then
  echo "RESULTAT: VULNERABLE (la clause injectee elargit le jeu de resultats)"
else
  echo "RESULTAT: CORRIGE (la valeur est liee comme une donnee)"
fi

# ============================================================================
# SONDE 2 — CVE-2023-48031 : extension de fichier non validee
# Le validateur ne controle que le type MIME du CONTENU, jamais l'extension.
# Un .bat dont le contenu passe pour du texte est donc accepte et conserve tel quel.
# (En-tete Cookie explicite : curl -F n'emet pas le cookie du fichier-jar.)
# ============================================================================
echo
echo "--- SONDE 2  CVE-2023-48031  televersement  POST /ticket/create"
read CUID CTOK CSID <<< "$(login "$CLIJAR" "email=client@example.test&password=clientpass")"
TMPD=$(mktemp -d)
printf 'contenu texte inoffensif\r\n' > "$TMPD/charge_utile.bat"
# On televerse depuis le dossier de travail avec un nom RELATIF : curl (build Windows)
# ne sait pas ouvrir un chemin mingw absolu (/tmp/...).
REP=$(cd "$TMPD" && curl -s -m 30 -H "Cookie: PHPSESSID=$CSID" -X POST "$API/ticket/create" \
  -F "csrf_userid=$CUID" -F "csrf_token=$CTOK" -F "title=Ticket avec piece jointe" \
  -F "content=ticket portant une piece jointe executable" -F "language=en" -F "departmentId=1" \
  -F "file=@charge_utile.bat;type=text/plain")
STORED=$(db "select file from development.ticket order by id desc limit 1")
echo "reponse   : $(echo "$REP" | head -c 90)"
echo "fichier   : $STORED"
case "$STORED" in
  *.bat) echo "RESULTAT: VULNERABLE (extension .bat conservee sur le serveur)" ;;
  *)     echo "RESULTAT: CORRIGE (le televersement est refuse)" ;;
esac
rm -rf "$TMPD"

# ============================================================================
# SONDE 3 — CVE-2025-10695 : SSRF non authentifiee sur /system/test-smtp
# ============================================================================
echo
echo "--- SONDE 3  CVE-2025-10695  SSRF  POST /system/test-smtp (anonyme)"
OUVERT=$(curl -s -m 30 -X POST "$API/system/test-smtp" -d "smtp-host=opensupports-db:3306&smtp-user=&smtp-pass=")
FERME=$(curl  -s -m 30 -X POST "$API/system/test-smtp" -d "smtp-host=opensupports-db:9999&smtp-user=&smtp-pass=")
echo "port interne ouvert (3306) : $(echo "$OUVERT" | head -c 90)"
echo "port interne ferme  (9999) : $(echo "$FERME"  | head -c 90)"
if echo "$OUVERT" | grep -q NO_PERMISSION; then
  echo "RESULTAT: CORRIGE (endpoint ferme aux anonymes une fois l'installation faite)"
else
  echo "RESULTAT: VULNERABLE (connexion sortante ouverte sur commande anonyme)"
fi

rm -f "$ADMJAR" "$CLIJAR"
echo
echo "=== fin des sondes"
