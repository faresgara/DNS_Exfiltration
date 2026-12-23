# DNS_Exfiltration

Outil d'analyse passive du trafic DNS (fichiers PCAP, puis capture en direct) qui attribue à
chaque machine un score de risque de 0 à 100, afin de révéler les tunnels DNS, l'exfiltration de
données et les domaines générés par algorithme (DGA).

> Projet académique en cours de développement. Le README complet (dépendances, exemples, mentions
> légales) sera rédigé à la fin du projet.

## Installation

Python **3.12** est requis.

```powershell
git clone https://github.com/faresgara/DNS_Exfiltration.git
cd DNS_Exfiltration
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1          # Linux : source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

## Ligne de commande

```powershell
python -m dnsexfil pcap tests/fixtures/mixed.pcap --alerts output/alerts.jsonl --report output/report.csv
```

Capture en direct (terminal administrateur et Npcap sous Windows, `sudo` sous Linux). `Ctrl+C`
arrête la capture et écrit quand même le rapport. À utiliser uniquement sur un réseau autorisé.

```powershell
python -m dnsexfil live --list-interfaces
python -m dnsexfil live --interface "Wi-Fi" --duration 90 --verbose
```

## Interface graphique

Une page locale permet d'analyser un fichier de capture depuis le navigateur. Lancez-la **depuis
le dossier du projet** :

```powershell
streamlit run gui/app.py
```

Ouvrez ensuite l'adresse affichée dans le terminal : http://localhost:8501.

1. Dans la barre latérale, chargez un fichier PCAP ou PCAPNG (200 Mo au maximum).
2. Gardez les règles par défaut, ou chargez votre propre fichier de règles YAML.
3. Cliquez sur **Analyse**.

La page affiche le classement des machines, les alertes avec leurs raisons, l'évolution du score
dans le temps et les détails du décodage. Les boutons de téléchargement fournissent le rapport CSV
et les alertes JSON, identiques aux fichiers produits par la ligne de commande.

**Essai rapide :** chargez `tests/fixtures/mixed.pcap`, qui contient une machine normale, un
tunnel DNS (`192.168.56.11`, domaine `tunnel.test`) et une machine DGA (`192.168.56.12`).

**Sécurité :** la page n'est accessible que depuis l'ordinateur qui la lance (`127.0.0.1`), les
statistiques d'utilisation de Streamlit sont désactivées et rien n'est envoyé sur le réseau
(voir `.streamlit/config.toml`). Le fichier analysé reste sur la machine.

**Limite actuelle :** sans modèle de classification, l'outil fonctionne avec les règles seules et
le score ne dépasse pas 60 (« suspect »).
