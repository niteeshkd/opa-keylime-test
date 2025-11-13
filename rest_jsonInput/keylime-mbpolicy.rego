#Sample OPA policy for measured boot attestation 
package mbpolicy 
import future.keywords.if

refstate := {
    "shim_authcode_sha256": "dbffd70a2c43fd2c1931f18b8f8c08c5181db15f996f747dfed34def52fad036",
    "grub_authcode_sha256": "acc00aad4b0413a8b349b4493f95830da6a7a44bd6fc1579f6f53c339c26cb05",
    "kernel_authcode_sha256": "d968af6fbb6210352455d1c67b49d7b3c414361c9ea1d2828ef15f6d5bac4d19",
    "kernel_plain_sha256": "2ae3edb0730ea74d74ed76da2f297888abd9a990ce95dbb51e7e088b74680292",
    "initrd_plain_sha256": "411a773dce24fddca247c8439182bf265504abb379be18f0f76df6ed3f575148"
}

# By default, do not allow.
default allow := false

allow {
    spec_granted
    kernel_plain_sha256_granted
    #initrd_plain_sha256_granted
    #grub_authcode_sha256_granted
    #shim_authcode_sha256_granted
    #kernel_authcode_sha256_granted
    #secure_boot_enabled
}

# If denied, also return the reasons
allow = denied {
    count(denied) > 0
}

spec_granted if {
    some i
    input.events[i].EventType == "EV_NO_ACTION" ;
    input.events[i].SpecID[0].specVersionMajor == 2
    input.events[i].SpecID[0].specVersionMinor == 0
}

kernel_plain_sha256_granted if {
    some i,j
    input.events[i].EventType == "EV_IPL"
    input.events[i].PCRIndex == 9
    input.events[i].Digests[j].AlgorithmId == "sha256"
    input.events[i].Digests[j].Digest == refstate.kernel_plain_sha256
}

initrd_plain_sha256_granted if {
    some i,j
    input.events[i].EventType == "EV_IPL"
    input.events[i].PCRIndex == 9
    input.events[i].Digests[j].AlgorithmId == "sha256"
    input.events[i].Digests[j].Digest == refstate.initrd_plain_sha256
}

grub_authcode_sha256_granted if {
    some i,j
    input.events[i].EventType == "EV_EFI_BOOT_SERVICES_APPLICATION"
    input.events[i].PCRIndex == 4
    input.events[i].Digests[j].AlgorithmId == "sha256"
    input.events[i].Digests[j].Digest == refstate.grub_authcode_sha256
}

shim_authcode_sha256_granted if {
    some i,j
    input.events[i].EventType == "EV_EFI_BOOT_SERVICES_APPLICATION"
    input.events[i].PCRIndex == 4
    input.events[i].Digests[j].AlgorithmId == "sha256"
    input.events[i].Digests[j].Digest == refstate.shim_authcode_sha256
}

kernel_authcode_sha256_granted if {
    some i,j
    input.events[i].EventType == "EV_EFI_BOOT_SERVICES_APPLICATION"
    input.events[i].PCRIndex == 4
    input.events[i].Digests[j].AlgorithmId == "sha256"
    input.events[i].Digests[j].Digest == refstate.kernel_authcode_sha256
}

secure_boot_enabled if {
    some i
    input.events[i].EventType == "EV_EFI_VARIABLE_DRIVER_CONFIG"
    input.events[i].PCRIndex == 7
    input.events[i].Event.UnicodeName == "SecureBoot"
}

denied[reason] {
    not spec_granted
    reason := "spec is not valid."
}

denied[reason] {
    not kernel_plain_sha256_granted
    reason := "kernel_plain_sha256 is not valid."
}

denied[reason] {
    not initrd_plain_sha256_granted
    reason := "initrd_plain_sha256 is not valid."
}

denied[reason] {
    not grub_authcode_sha256_granted
    reason := "grub_authcode_sha256 is not valid."
}

denied[reason] {
    not shim_authcode_sha256_granted
    reason := "shim_authcode_sha256 is not valid."
}

denied[reason] {
    not kernel_authcode_sha256_granted
    reason := "kernel_authcode_sha256 is not valid."
}

denied[reason] {
    not secure_boot_enabled
    reason := "secure boot is not enabled."
}
