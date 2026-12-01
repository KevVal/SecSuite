// Règle de test : détecte le fichier de test antivirus standard EICAR (inoffensif).
// Ajoutez vos règles .yar dans ce dossier ; elles sont compilées au lancement du scan.
rule EICAR_Test_File
{
    meta:
        description = "Fichier de test antivirus EICAR"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar at 0
}
