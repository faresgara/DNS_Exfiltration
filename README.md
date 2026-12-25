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
python -m dnsexfil pcap tests/fixtures/mixed.pcap --model models/classifier.joblib --alerts output/alerts.jsonl --report output/report.csv
```

`--model` ajoute le modèle de classification aux règles. Sans cette option, l'outil utilise les
règles seules et le score ne dépasse pas 60 (« suspect ») : le niveau « critique » (70) exige que
les règles et le modèle soient d'accord.

Capture en direct (terminal administrateur et Npcap sous Windows, `sudo` sous Linux). `Ctrl+C`
arrête la capture et écrit quand même le rapport. À utiliser uniquement sur un réseau autorisé.

```powershell
python -m dnsexfil live --list-interfaces
python -m dnsexfil live --interface "Wi-Fi" --duration 90 --model models/classifier.joblib
```

## Fichiers abîmés et performances

L'outil signale les résultats auxquels il ne faut pas se fier : fichier coupé ou abîmé (seul le
début est analysé), capture sans DNS, paquets qui ne sont pas dans l'ordre du temps. Dans ce
dernier cas, triez d'abord le fichier avec l'outil de Wireshark :
`reordercap entree.pcap sortie.pcap`.

`python lab/benchmark.py` mesure la vitesse de la commande complète, avec le modèle, sur deux
captures de 100 000 requêtes et 100 000 réponses. Valeur la plus lente de deux mesures (Windows 11,
processeur Intel) :

| Capture | Durée | Objectif |
|---|---|---|
| Mélange : 20 machines normales, un tunnel, un DGA | 46,1 s | < 60 s, atteint |
| Cas le plus difficile : uniquement des noms de tunnel très longs, tous différents | 73,4 s | < 60 s, **non atteint** |

La prédiction prend moins de 0,5 ms par nom (objectif : 1 ms).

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

**Modèle :** l'option « Use the classifier », active par défaut, utilise
`models/classifier.joblib`. Désactivez-la pour comparer avec les règles seules.

## Modèle de classification

Le modèle classe un nom de domaine en `legit`, `tunnel` ou `dga`. Il est fourni dans `models/`,
avec ses résultats sur le jeu de validation (`classifier.metrics.json`).

Les données ne sont pas publiées, car certaines sources n'ont pas de licence claire. Pour
reconstruire le modèle, placez les fichiers publics dans `data/raw/`, puis lancez :

```powershell
python lab/build_dataset.py
python -m dnsexfil train --data data/processed/train.csv --output models/classifier.joblib
```

| Classe | Source | Emplacement |
|---|---|---|
| legit | [Cisco Umbrella top 1M](https://s3-us-west-1.amazonaws.com/umbrella-static/index.html) | `data/raw/umbrella/top-1m.csv.zip` |
| dga | [chrmor/DGA_domains_dataset](https://github.com/chrmor/DGA_domains_dataset), Cucchiarelli et al. (2021), <https://doi.org/10.1016/j.eswa.2020.114551> | `data/raw/dga/dga_domains_full.csv` |
| tunnel | [GraphTunnel](https://github.com/ggyggy666/DNS-Tunnel-Datasets) et noms synthétiques | `data/raw/graphtunnel/*.pcap` |

Le notebook [`notebooks/comparison.ipynb`](notebooks/comparison.ipynb) compare ce modèle avec de
simples seuils sur le même jeu de test. Ses résultats se lisent directement sur GitHub ; il faut
les données ci-dessus pour le relancer.

**Attention :** ne chargez que des fichiers `.joblib` produits par ce projet. Charger un fichier
inconnu peut exécuter du code.
