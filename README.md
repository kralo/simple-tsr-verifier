# Standalone RFC 3161 Time-Stamp Protocol (TSP) Response Verifier

## Download
   see releases
   
## Usage
see ```--help```, most common probably
```
$ java -jar verifyTSR.jar --help
Usage: [options] <ResponseFile.tsr> <certchain.der>
```

## Motivation
openssl cannot verify TSRs which have been signed with RSA PSS, but bouncycastle can
```
$ openssl ts -verify -in rwcert.tsr -data emptyfile -CAfile certchain.der 
Verification: FAILED
4087BE03097C0000:error:0200008A:rsa routines:RSA_padding_check_PKCS1_type_1:invalid padding:../crypto/rsa/rsa_pk1.c:79:
4087BE03097C0000:error:02000072:rsa routines:rsa_ossl_public_decrypt:padding check failed:../crypto/rsa/rsa_ossl.c:697:
4087BE03097C0000:error:1C880004:Provider routines:rsa_verify:RSA lib:../providers/implementations/signature/rsa_sig.c:774:
4087BE03097C0000:error:10800069:PKCS7 routines:PKCS7_signatureVerify:signature failure:../crypto/pkcs7/pk7_doit.c:1137:
4087BE03097C0000:error:1780006D:time stamp routines:TS_RESP_verify_signature:signature failure:../crypto/ts/ts_rsp_verify.c:148:
```

## Caveat

cert-chain validation is not cryptographically sound (needs proper checks for signed by issuer)

## Example Output

```

file: /rwcert.tsr
Status info:
0 Operation Okay
Failure info: unspecified

TST info:
Policy OID:1.3.6.1.4.1.15787.2.1.7.2.1
Nonce: unspecified
tokenSerial: 6010661740426251060
Imprint: SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Timestamp: 30 Jan 2026 19:53:01 GMT
Accuracy:  +-0.997000
Ordering: false
TSA name: unspecified
Signer Issuer: C=DE,O=DGN Deutsches Gesundheitsnetz Service GmbH,CN=dgnservice fCA25
Signer Serial:2795504249982810352 (0x26cba04ddc51f8f0)
Signer Version: 1
Signature Algorithm: RSAPSS
cert chain: C=DE,O=DGN Deutsches Gesundheitsnetz Service GmbH,CN=dgnservice TSS25, serial: 2795504249982810352
cert chain: C=DE,O=DGN Deutsches Gesundheitsnetz Service GmbH,CN=dgnservice fCA25, serial: 8018075861648091823
cert chain: C=DE,O=DGN Deutsches Gesundheitsnetz Service GmbH,CN=dgnservice Root25, serial: 2870440648898915813
Token Signature validated successfully.

file: /rnocert.tsr
Status info:
0 Operation Okay
Failure info: unspecified

TST info:
Policy OID:1.3.6.1.4.1.15787.2.1.7.2.1
Nonce: unspecified
tokenSerial: 1479422277342493526
Imprint: SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Timestamp: 30 Jan 2026 19:54:43 GMT
Accuracy:  +-0.997000
Ordering: false
TSA name: unspecified
Signer Issuer: C=DE,O=DGN Deutsches Gesundheitsnetz Service GmbH,CN=dgnservice fCA25
Signer Serial:2795504249982810352 (0x26cba04ddc51f8f0)
Signer Version: 1
Signature Algorithm: RSAPSS
Cert not embedded in TSR
Token Signature not verified. No certificate

file: /rwcert2.tsr
Status info:
0 Operation Okay
Failure info: unspecified

TST info:
Policy OID:1.3.6.1.4.1.22177.300.22.1
Nonce: unspecified
tokenSerial: 1200772013870364494973927601846083574196244496768
Imprint: SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Timestamp: 31 Jan 2026 20:43:55 GMT
Accuracy: unspecified
Ordering: false
TSA name: unspecified
Signer Issuer: C=DE,O=Verein zur Foerderung eines Deutschen Forschungsnetzes e. V.,OU=DFN-PKI,CN=DFN-Verein Global Issuing CA
Signer Serial:12692311243430089123841356985 (0x2902d573330f78e2f49eb4b9)
Signer Version: 1
Signature Algorithm: SHA256WITHRSA
cert chain: C=DE,ST=Berlin,L=Berlin,O=Verein zur Foerderung eines Deutschen Forschungsnetzes e. V.,OU=Geschaeftsstelle,Pseudonym=Zeitstempel 2023,CN=PN: Zeitstempel 2023, serial: 12692311243430089123841356985
cert chain: C=DE,O=Verein zur Foerderung eines Deutschen Forschungsnetzes e. V.,OU=DFN-PKI,CN=DFN-Verein Global Issuing CA, serial: 7709478377892925
cert chain: C=DE,O=Verein zur Foerderung eines Deutschen Forschungsnetzes e. V.,OU=DFN-PKI,CN=DFN-Verein Certification Authority 2, serial: 16360405335420557697
cert chain: C=DE,O=T-Systems Enterprise Services GmbH,OU=T-Systems Trust Center,CN=T-TeleSec GlobalRoot Class 2, serial: 1
Token Signature validated successfully.
```
