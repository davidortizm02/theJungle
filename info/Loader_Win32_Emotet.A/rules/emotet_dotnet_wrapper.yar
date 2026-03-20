rule Loader_MSIL_Emotet_GodClr_Advanced
{
    meta:
        author      = "David Ortiz"
        description = "Detecta loader GodPotato (.NET) usado en campañas de Emotet"
        reference   = "https://bazaar.abuse.ch/sample/089b1081440a30970c863894845ae91e0dcbd8d91d73ac98c731ff3f1606caf6/"
        date        = "2025-03-19"
        sha256      = "089b1081440a30970c863894845ae91e0dcbd8d91d73ac98c731ff3f1606caf6"

    strings:
        // Estructura PE y .NET
        $mscoree   = "_CorDllMain" ascii
        $internal  = "godClr.dll" ascii wide

        // Funciones de inyección y evasión
        $func1     = "InjectShellcode" ascii wide
        $func2     = "DownloadAndRunWithToken" ascii wide

        // IoCs (Red y Persistencia)
        $c2        = "http://103.79.78.162/upsupx3.txt" ascii wide
        $schtask   = "schtasks /create /tn \"RunFile\"" ascii wide nocase

        // Artefacto del compilador (PDB)
        $pdb       = "D:\\work\\BaiduSyncdisk\\code\\godClr" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D 
        and $mscoree 
        and (
            $pdb or 
            $c2 or 
            $schtask or 
            ($internal and all of ($func*))
        )
}
