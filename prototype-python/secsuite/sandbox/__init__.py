"""Analyse comportementale en environnement isolé (sans Tk).

- `report`      : modèle d'événements + règles d'analyse communes aux deux moteurs ;
- `guest`       : Windows Sandbox (machine virtuelle jetable) avec script de surveillance dans la VM ;
- `appcontainer`: exécution restreinte sur ce PC (AppContainer sans capacité + job Windows).
"""
