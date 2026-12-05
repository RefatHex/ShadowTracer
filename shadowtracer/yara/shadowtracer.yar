/*
   ShadowTracer YARA ruleset — distributed to agents via Wazuh native centralized
   configuration (agent-group shared folder: /var/ossec/etc/shared/<group>/).
   Kept deliberately small: the shared folder is synced to every agent in the group.

   Author: ShadowTracer project. Licence: same as the repo.
   No third-party rules are bundled here (see docs/design/LICENSE_INVENTORY.md for
   the attribution requirements that adding any would carry).
*/

rule ShadowTracer_EICAR_Test
{
    meta:
        author      = "ShadowTracer"
        description = "EICAR anti-malware test file (RFC-style harmless test string)"
        reference   = "https://www.eicar.org/download-anti-malware-testfile/"
        severity    = "test"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
