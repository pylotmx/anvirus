rule Malicious_JS_CoinHive {
    meta:
        description = "Detects CoinHive or similar cryptominers"
        author = "NutMediv"
        weight = 50
    strings:
        $s1 = "coinhive.min.js" ascii wide nocase
        $s2 = "CoinHive.Anonymous" ascii wide nocase
        $s3 = "c.start()" ascii wide nocase
    condition:
        2 of ($s*)
}

rule Obfuscator_Packer_Signature {
    meta:
        description = "Detects common JS obfuscator unpacking routines"
        author = "NutMediv"
        weight = 30
    strings:
        $eval1 = "eval(function(p,a,c,k,e,d)"
        $eval2 = "eval(function(p,a,c,k,e,r)"
    condition:
        any of ($eval*)
}

rule Suspicious_DOM_Manipulation {
    meta:
        description = "Suspicious iframe injections or extreme DOM manipulaton"
        author = "NutMediv"
        weight = 20
    strings:
        $s1 = "document.createElement('iframe')" ascii wide nocase
        $s2 = ".style.display='none'" ascii wide nocase
        $s3 = "document.write(unescape(" ascii wide nocase
    condition:
        ($s1 and $s2) or $s3
}
