<#

.SYNOPSIS
    Test Microsoft Online Responder (OCSP) servers to ensure they return valid, correctly signed responses.

.DESCRIPTION
    This function tests one or more Online Responders in two ways.

    The configuration check reads each revocation configuration on the responder using the OCSPAdmin COM interface. It reports the configuration status, the CA certificate, and the configured signing certificate, and flags configuration errors and expired or expiring certificates. This check requires the Online Responder management tools on the computer running the function and administrative rights on the responder.

    The HTTP test sends an OCSP request to each responder and validates the response. The request asks about the responder's own signing certificate, which is issued by the CA being tested, so no separate test certificate is needed. If the signing certificate is not known, a random serial number is used instead. The response must be successful, must answer the question asked, must carry a valid signature from an authorized signer (the CA itself, or a certificate issued by the CA with the OCSP Signing enhanced key usage), and must not be stale.

    Signatures using RSA (PKCS #1 v1.5 and PSS), ECDSA, and ML-DSA are supported. ML-DSA verification requires PowerShell 7.6 or later (.NET 10) on a version of Windows that supports ML-DSA. On other hosts, ML-DSA responses are still tested, but the signature check is reported as a warning rather than verified.

    Any OCSP responder, including public responders and responders that are not Microsoft Online Responders, can be tested with the Uri parameter. The configuration check is skipped for these responders. Specify the CA certificate with the CACertificate parameter to run the full HTTP test. Without it, a valid request cannot be built, so the function runs a reachability test only: it sends a request for an unknown CA and confirms the responder returns a well-formed OCSP response, then reports the result as a warning.

    The function returns one result object per responder per CA. The Result property is Pass, Warning, or Fail, and the Reason property explains any warnings or failures.

.PARAMETER ComputerName
    The DNS host name of one or more Online Responders to test. Accepts pipeline input by value and by property name (DnsHostName or Name), so computer objects returned by Get-ADComputer can be piped to the function. Distinguished names are resolved to DNS host names automatically. A value that begins with http:// or https:// is treated as if it had been specified with the Uri parameter.

.PARAMETER Uri
    The full URL of one or more OCSP responders to test, such as http://ocsp.example.com/ocsp. OCSP is normally served over HTTP, so a warning is displayed when an HTTPS URL is specified, but the URL is tested as specified. The configuration check is skipped. Specify the CACertificate parameter to run the full HTTP test. Without it, only a reachability test is run.

.PARAMETER CACertificate
    One or more CA certificates to test against each responder, as X509Certificate2 objects or paths to certificate files. When specified, the HTTP test uses these certificates instead of the CA certificates in the responder's revocation configurations. This allows the HTTP test to run when the Online Responder management tools are not installed or the responder cannot be reached over RPC. Required when -SkipConfigurationCheck is specified, and required with -Uri for any test beyond reachability.

.PARAMETER SerialNumber
    The serial number, in hexadecimal, of a certificate to query. When specified, the responder's answer for this certificate is reported for information and does not affect the result. If not specified, the serial number of the responder's signing certificate is used, or a random serial number if the signing certificate is not known. Some responders, such as Cloudflare's, return internalError for serial numbers they did not issue. When a random serial number is used, this is reported as a warning, and this parameter is needed to run the full test.

.PARAMETER Path
    The web path of the OCSP endpoint on each responder specified with the ComputerName parameter. The default is /ocsp, the default virtual directory for the Microsoft Online Responder.

.PARAMETER TimeoutSeconds
    The number of seconds to wait for an HTTP response. The default is 15 seconds.

.PARAMETER ExpirationWarningDays
    The number of days before expiration at which CA certificates are reported as a warning. The default is 30 days. Responder signing certificates are short-lived (two weeks with the default OCSP Response Signing template) and renewed automatically, so they are reported as a warning only when less than 20% of their validity period remains, which indicates that automatic renewal may not be working.

.PARAMETER SkipConfigurationCheck
    Skip the OCSPAdmin configuration check and run only the HTTP test. Requires -CACertificate.

.PARAMETER SkipHttpTest
    Skip the HTTP test and run only the OCSPAdmin configuration check.

.INPUTS
    System.String. Host names, distinguished names, or URLs, or objects with a DnsHostName, Name, or Uri property, such as the output of Get-ADComputer.

.OUTPUTS
    PSCustomObject (ADCSTools.OcspResponderTestResult). One object per responder per CA. The SignerCertificate property contains the X509Certificate2 object that signed the response.

.EXAMPLE
    Test-OcspResponder -ComputerName ocsp1.corp.example.net, ocsp2.corp.example.net

    This example tests every revocation configuration on two Online Responders.

.EXAMPLE
    Get-ADComputer -Filter 'Name -like "OCSP*"' | Test-OcspResponder

    This example tests every Online Responder whose computer name begins with OCSP.

.EXAMPLE
    Test-OcspResponder -ComputerName ocsp.corp.example.net -CACertificate C:\Certs\IssuingCA.cer -SkipConfigurationCheck

    This example runs only the HTTP test against the load-balanced name ocsp.corp.example.net, using the specified CA certificate. The Online Responder management tools are not required.

.EXAMPLE
    Test-OcspResponder -Uri http://ocsp.example.com/ -CACertificate C:\Certs\PublicIssuingCA.cer -SerialNumber 0A1B2C3D4E5F

    This example tests a public OCSP responder for the specified CA and reports the status of the certificate with the specified serial number.

.EXAMPLE
    Test-OcspResponder -Uri http://ocsp.example.com/

    This example confirms that the OCSP responder is reachable and returns a well-formed OCSP response. Because no CA certificate is specified, the response signature and certificate status are not tested.

.EXAMPLE
    Test-OcspResponder -ComputerName ocsp1.corp.example.net | Where-Object Result -ne 'Pass' | Format-List *

    This example shows every property of any result that is not Pass.

.EXAMPLE
    (Test-OcspResponder -ComputerName ocsp1.corp.example.net).SignerCertificate | Format-List Subject, Issuer, Thumbprint, NotAfter

    This example shows the certificates the responder used to sign its responses.

.LINK
    https://github.com/richardhicks/adcstools/blob/main/Functions/Test-OcspResponder.ps1

.LINK
    https://www.rfc-editor.org/rfc/rfc6960

.LINK
    https://learn.microsoft.com/en-us/windows/win32/api/certadm/nn-certadm-iocspadmin

.LINK
    https://www.richardhicks.com/

.NOTES
    Version:        1.0
    Creation Date:  December 18, 2026
    Last Updated:   December 20, 2026
    Author:         Richard Hicks
    Organization:   Richard M. Hicks Consulting, Inc.
    Contact:        rich@richardhicks.com
    Website:        https://www.richardhicks.com/

#>

Function Test-OcspResponder {

    [CmdletBinding(DefaultParameterSetName = 'ComputerName')]
    [OutputType([PSCustomObject])]

    Param (

        [Parameter(Mandatory, Position = 0, ParameterSetName = 'ComputerName', ValueFromPipeline, ValueFromPipelineByPropertyName, HelpMessage = 'Enter the DNS host name of one or more Online Responders.')]
        [Alias('DnsHostName', 'Name')]
        [ValidateNotNullOrEmpty()]
        [String[]]$ComputerName,

        [Parameter(Mandatory, ParameterSetName = 'Uri', ValueFromPipelineByPropertyName, HelpMessage = 'Enter the full URL of one or more OCSP responders.')]
        [ValidatePattern('^https?://')]
        [String[]]$Uri,

        [ValidateNotNullOrEmpty()]
        [Object[]]$CACertificate,

        [ValidatePattern('^[0-9A-Fa-f\s:]+$')]
        [String]$SerialNumber,

        [Parameter(ParameterSetName = 'ComputerName')]
        [ValidatePattern('^/')]
        [String]$Path = '/ocsp',

        [ValidateRange(1, 300)]
        [Int]$TimeoutSeconds = 15,

        [ValidateRange(0, 3650)]
        [Int]$ExpirationWarningDays = 30,

        [Parameter(ParameterSetName = 'ComputerName')]
        [Switch]$SkipConfigurationCheck,

        [Parameter(ParameterSetName = 'ComputerName')]
        [Switch]$SkipHttpTest

    )

    Begin {

        #Region Helper functions

        # Copy a range of bytes into a new array
        Function Get-ByteRange {

            Param (

                [Byte[]]$Bytes,
                [Int]$Offset,
                [Int]$Count

            )

            $Range = [Byte[]]::new($Count)
            [Array]::Copy($Bytes, $Offset, $Range, 0, $Count)
            Return , $Range

        }

        # Compare two byte arrays
        Function Test-ByteArrayEqual {

            Param (

                [Byte[]]$First,
                [Byte[]]$Second

            )

            If ($Null -eq $First -or $Null -eq $Second) {

                Return $False

            }

            Return ([Convert]::ToBase64String($First) -ceq [Convert]::ToBase64String($Second))

        }

        # Convert a byte array to a hexadecimal string
        Function ConvertTo-HexString {

            Param (

                [Byte[]]$Bytes

            )

            Return ([BitConverter]::ToString($Bytes) -Replace '-', '')

        }

        # Read the DER element (tag, length, value) that starts at the specified offset
        Function Read-DerElement {

            Param (

                [Byte[]]$Bytes,
                [Int]$Offset

            )

            If ($Offset + 2 -gt $Bytes.Length) {

                Throw 'Unexpected end of DER data.'

            }

            $LengthByte = $Bytes[$Offset + 1]
            $HeaderLength = 2

            If ($LengthByte -lt 0x80) {

                [Int64]$Length = $LengthByte

            }

            ElseIf ($LengthByte -eq 0x80) {

                Throw 'Indefinite-length encoding is not valid DER.'

            }

            Else {

                $LengthOctets = $LengthByte -band 0x7F

                If ($LengthOctets -gt 4 -or ($Offset + 2 + $LengthOctets) -gt $Bytes.Length) {

                    Throw 'Invalid DER length encoding.'

                }

                [Int64]$Length = 0

                For ($i = 0; $i -lt $LengthOctets; $i++) {

                    $Length = ($Length * 256) + $Bytes[$Offset + 2 + $i]

                }

                $HeaderLength += $LengthOctets

            }

            $ValueOffset = $Offset + $HeaderLength

            If (($ValueOffset + $Length) -gt $Bytes.Length) {

                Throw 'DER element length exceeds the available data.'

            }

            Return [PSCustomObject]@{

                Tag         = $Bytes[$Offset]
                Offset      = $Offset
                ValueOffset = [Int]$ValueOffset
                Length      = [Int]$Length
                End         = [Int]($ValueOffset + $Length)

            }

        }

        # Return the child elements of a constructed DER element
        Function Get-DerChild {

            Param (

                [Byte[]]$Bytes,
                [PSCustomObject]$Element

            )

            $Position = $Element.ValueOffset

            While ($Position -lt $Element.End) {

                $Child = Read-DerElement -Bytes $Bytes -Offset $Position

                If ($Child.End -gt $Element.End) {

                    Throw 'DER child element extends beyond its parent.'

                }

                $Child
                $Position = $Child.End

            }

        }

        # Return the value bytes of a DER element
        Function Get-DerValue {

            Param (

                [Byte[]]$Bytes,
                [PSCustomObject]$Element

            )

            Return , (Get-ByteRange -Bytes $Bytes -Offset $Element.ValueOffset -Count $Element.Length)

        }

        # Return the complete encoding (tag, length, and value) of a DER element
        Function Get-DerEncoded {

            Param (

                [Byte[]]$Bytes,
                [PSCustomObject]$Element

            )

            Return , (Get-ByteRange -Bytes $Bytes -Offset $Element.Offset -Count ($Element.End - $Element.Offset))

        }

        # Encode a DER element from a tag and value
        Function ConvertTo-DerElement {

            Param (

                [Byte]$Tag,
                [Byte[]]$Value

            )

            If ($Null -eq $Value) {

                $Value = [Byte[]]::new(0)

            }

            $Length = $Value.Length

            If ($Length -lt 0x80) {

                $Header = [Byte[]]@($Tag, $Length)

            }

            Else {

                $LengthBytes = [System.Collections.Generic.List[Byte]]::new()

                While ($Length -gt 0) {

                    $LengthBytes.Insert(0, [Byte]($Length -band 0xFF))
                    $Length = $Length -shr 8

                }

                $Header = [Byte[]](@($Tag, (0x80 -bor $LengthBytes.Count)) + $LengthBytes.ToArray())

            }

            Return , [Byte[]]($Header + $Value)

        }

        # Decode a DER object identifier value to dotted-decimal format
        Function ConvertFrom-DerOid {

            Param (

                [Byte[]]$Value

            )

            $Arcs = [System.Collections.Generic.List[String]]::new()
            $Current = [BigInt]0
            $First = $True

            ForEach ($Byte in $Value) {

                $Current = ($Current * 128) + ($Byte -band 0x7F)

                If (($Byte -band 0x80) -eq 0) {

                    If ($First) {

                        If ($Current -lt 40) {

                            $Arcs.Add('0')
                            $Arcs.Add($Current.ToString())

                        }

                        ElseIf ($Current -lt 80) {

                            $Arcs.Add('1')
                            $Arcs.Add(($Current - 40).ToString())

                        }

                        Else {

                            $Arcs.Add('2')
                            $Arcs.Add(($Current - 80).ToString())

                        }

                        $First = $False

                    }

                    Else {

                        $Arcs.Add($Current.ToString())

                    }

                    $Current = [BigInt]0

                }

            }

            Return ($Arcs -Join '.')

        }

        # Decode a small DER integer value
        Function ConvertFrom-DerInteger {

            Param (

                [Byte[]]$Value

            )

            [Int64]$Number = 0

            ForEach ($Byte in $Value) {

                $Number = ($Number * 256) + $Byte

            }

            Return $Number

        }

        # Decode a DER GeneralizedTime value to a UTC DateTime
        Function ConvertFrom-GeneralizedTime {

            Param (

                [Byte[]]$Value

            )

            $Text = [System.Text.Encoding]::ASCII.GetString($Value)
            $Formats = [String[]]@('yyyyMMddHHmmss\Z', 'yyyyMMddHHmmss.FFFFFFF\Z')
            $Styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal

            Return [DateTime]::ParseExact($Text, $Formats, [System.Globalization.CultureInfo]::InvariantCulture, $Styles)

        }

        # Read an AlgorithmIdentifier element. Parameters are returned as a separate encoded byte array
        Function Get-AlgorithmIdentifier {

            Param (

                [Byte[]]$Bytes,
                [PSCustomObject]$Element

            )

            $Fields = @(Get-DerChild -Bytes $Bytes -Element $Element)
            $Parameters = $Null

            If ($Fields.Count -gt 1 -and $Fields[1].Tag -ne 0x05) {

                $Parameters = Get-DerEncoded -Bytes $Bytes -Element $Fields[1]

            }

            Return [PSCustomObject]@{

                Oid        = ConvertFrom-DerOid -Value (Get-DerValue -Bytes $Bytes -Element $Fields[0])
                Parameters = $Parameters

            }

        }

        # Parse the fields of a certificate needed to build OCSP requests and verify signatures
        Function Get-CertificateDetail {

            Param (

                [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate

            )

            $Raw = $Certificate.RawData
            $CertificateElement = Read-DerElement -Bytes $Raw -Offset 0
            $Parts = @(Get-DerChild -Bytes $Raw -Element $CertificateElement)
            $TbsFields = @(Get-DerChild -Bytes $Raw -Element $Parts[0])

            # Skip the optional [0] version field
            $Index = 0

            If ($TbsFields[0].Tag -eq 0xA0) {

                $Index = 1

            }

            $SpkiElement = $TbsFields[$Index + 5]
            $SpkiFields = @(Get-DerChild -Bytes $Raw -Element $SpkiElement)
            $KeyBits = Get-DerValue -Bytes $Raw -Element $SpkiFields[1]
            $SignatureBits = Get-DerValue -Bytes $Raw -Element $Parts[2]

            Return [PSCustomObject]@{

                Certificate          = $Certificate
                TbsCertificate       = Get-DerEncoded -Bytes $Raw -Element $Parts[0]
                SignatureAlgorithm   = Get-AlgorithmIdentifier -Bytes $Raw -Element $Parts[1]
                Signature            = Get-ByteRange -Bytes $SignatureBits -Offset 1 -Count ($SignatureBits.Length - 1)
                SerialNumber         = Get-DerValue -Bytes $Raw -Element $TbsFields[$Index]
                IssuerName           = Get-DerEncoded -Bytes $Raw -Element $TbsFields[$Index + 2]
                SubjectName          = Get-DerEncoded -Bytes $Raw -Element $TbsFields[$Index + 4]
                SubjectPublicKeyInfo = Get-DerEncoded -Bytes $Raw -Element $SpkiElement
                PublicKey            = Get-ByteRange -Bytes $KeyBits -Offset 1 -Count ($KeyBits.Length - 1)

            }

        }

        # Convert a DER-encoded ECDSA signature to the IEEE P1363 format used by .NET
        Function ConvertTo-P1363Signature {

            Param (

                [Byte[]]$Signature,
                [Int]$FieldSize

            )

            $Sequence = Read-DerElement -Bytes $Signature -Offset 0
            $Integers = @(Get-DerChild -Bytes $Signature -Element $Sequence)

            If ($Integers.Count -ne 2) {

                Throw 'The ECDSA signature is not correctly encoded.'

            }

            $Output = [Byte[]]::new($FieldSize * 2)

            For ($n = 0; $n -lt 2; $n++) {

                $Value = Get-DerValue -Bytes $Signature -Element $Integers[$n]
                $Start = 0

                While ($Start -lt ($Value.Length - 1) -and $Value[$Start] -eq 0) {

                    $Start++

                }

                $Length = $Value.Length - $Start

                If ($Length -gt $FieldSize) {

                    Throw 'The ECDSA signature component is larger than the key size.'

                }

                [Array]::Copy($Value, $Start, $Output, ($n * $FieldSize) + ($FieldSize - $Length), $Length)

            }

            Return , $Output

        }

        # Verify a signature. Valid is True or False, or Null when the signature cannot be verified on this host
        Function Test-DerSignature {

            Param (

                [Byte[]]$Data,
                [Byte[]]$Signature,
                [PSCustomObject]$Algorithm,
                [PSCustomObject]$Signer

            )

            $Definition = $SignatureAlgorithms[$Algorithm.Oid]

            If ($Null -eq $Definition) {

                Return [PSCustomObject]@{ Algorithm = $Algorithm.Oid; Valid = $Null; Message = "Signature algorithm $($Algorithm.Oid) is not supported by this function." }

            }

            $Valid = $Null
            $Message = $Null

            Try {

                Switch ($Definition.Type) {

                    'RSA' {

                        $Rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Signer.Certificate)

                        If ($Null -eq $Rsa) {

                            $Valid = $False
                            $Message = 'The signer does not have an RSA key.'

                        }

                        Else {

                            $Valid = $Rsa.VerifyData($Data, $Signature, [System.Security.Cryptography.HashAlgorithmName]::new($Definition.Hash), [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)

                        }

                    }

                    'RSAPSS' {

                        # RSASSA-PSS parameters. Defaults are SHA-1 with a 20-byte salt (RFC 4055)
                        $Hash = 'SHA1'
                        $MaskHash = 'SHA1'
                        $SaltLength = 20

                        If ($Algorithm.Parameters) {

                            $ParameterBytes = $Algorithm.Parameters
                            $ParameterSequence = Read-DerElement -Bytes $ParameterBytes -Offset 0

                            ForEach ($Field in @(Get-DerChild -Bytes $ParameterBytes -Element $ParameterSequence)) {

                                $Inner = Read-DerElement -Bytes $ParameterBytes -Offset $Field.ValueOffset

                                Switch ($Field.Tag) {

                                    0xA0 {

                                        $Hash = $HashAlgorithmOids[(Get-AlgorithmIdentifier -Bytes $ParameterBytes -Element $Inner).Oid]

                                    }

                                    0xA1 {

                                        $MaskGeneration = Get-AlgorithmIdentifier -Bytes $ParameterBytes -Element $Inner

                                        If ($MaskGeneration.Parameters) {

                                            $MaskElement = Read-DerElement -Bytes $MaskGeneration.Parameters -Offset 0
                                            $MaskHash = $HashAlgorithmOids[(Get-AlgorithmIdentifier -Bytes $MaskGeneration.Parameters -Element $MaskElement).Oid]

                                        }

                                    }

                                    0xA2 {

                                        $SaltLength = ConvertFrom-DerInteger -Value (Get-DerValue -Bytes $ParameterBytes -Element $Inner)

                                    }

                                }

                            }

                        }

                        # .NET verifies PSS signatures only when MGF1 uses the same hash and the salt length equals the hash length
                        If (-Not $Hash -or $MaskHash -ne $Hash -or $SaltLength -ne $HashLengths[$Hash]) {

                            $Message = 'The RSASSA-PSS parameters of this signature cannot be verified by .NET.'

                        }

                        Else {

                            $Rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Signer.Certificate)

                            If ($Null -eq $Rsa) {

                                $Valid = $False
                                $Message = 'The signer does not have an RSA key.'

                            }

                            Else {

                                $Valid = $Rsa.VerifyData($Data, $Signature, [System.Security.Cryptography.HashAlgorithmName]::new($Hash), [System.Security.Cryptography.RSASignaturePadding]::Pss)

                            }

                        }

                    }

                    'ECDSA' {

                        $Ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Signer.Certificate)

                        If ($Null -eq $Ecdsa) {

                            $Valid = $False
                            $Message = 'The signer does not have an ECDSA key.'

                        }

                        Else {

                            $FieldSize = [Int][Math]::Ceiling($Ecdsa.KeySize / 8)
                            $P1363 = ConvertTo-P1363Signature -Signature $Signature -FieldSize $FieldSize
                            $Valid = $Ecdsa.VerifyData($Data, $P1363, [System.Security.Cryptography.HashAlgorithmName]::new($Definition.Hash))

                        }

                    }

                    'MLDSA' {

                        # The MLDsa class is available in .NET 10 (PowerShell 7.6) and later
                        $MLDsaType = 'System.Security.Cryptography.MLDsa' -as [Type]

                        If ($Null -eq $MLDsaType -or -Not $MLDsaType::IsSupported) {

                            $Message = "$($Definition.Name) signature verification requires PowerShell 7.6 or later on a version of Windows that supports ML-DSA."

                        }

                        Else {

                            $MLDsaKey = $MLDsaType::ImportSubjectPublicKeyInfo($Signer.SubjectPublicKeyInfo)

                            Try {

                                # Pure ML-DSA with an empty context string (RFC 9881)
                                $Valid = $MLDsaKey.VerifyData($Data, $Signature, [Byte[]]::new(0))

                            }

                            Finally {

                                $MLDsaKey.Dispose()

                            }

                        }

                    }

                }

            }

            Catch {

                $Valid = $Null
                $Message = "Unable to verify the $($Definition.Name) signature. $($_.Exception.Message)"

            }

            Return [PSCustomObject]@{ Algorithm = $Definition.Name; Valid = $Valid; Message = $Message }

        }

        # Parse an OCSP response (RFC 6960)
        Function Read-OcspResponse {

            Param (

                [Byte[]]$Bytes

            )

            $Top = Read-DerElement -Bytes $Bytes -Offset 0
            $TopFields = @(Get-DerChild -Bytes $Bytes -Element $Top)

            If ($TopFields[0].Tag -ne 0x0A) {

                Throw 'The response does not begin with an OCSP response status.'

            }

            $Parsed = [Ordered]@{

                ResponseStatus     = [Int](Get-DerValue -Bytes $Bytes -Element $TopFields[0])[0]
                TbsResponseData    = $Null
                SignatureAlgorithm = $Null
                Signature          = $Null
                Certificates       = [System.Collections.Generic.List[Object]]::new()
                ResponderIdType    = $Null
                ResponderId        = $Null
                ProducedAt         = $Null
                SingleResponses    = [System.Collections.Generic.List[Object]]::new()

            }

            # Only successful responses carry response bytes
            If ($Parsed.ResponseStatus -ne 0) {

                Return [PSCustomObject]$Parsed

            }

            If ($TopFields.Count -lt 2 -or $TopFields[1].Tag -ne 0xA0) {

                Throw 'The successful response does not contain response bytes.'

            }

            $ResponseBytes = Read-DerElement -Bytes $Bytes -Offset $TopFields[1].ValueOffset
            $ResponseBytesFields = @(Get-DerChild -Bytes $Bytes -Element $ResponseBytes)
            $ResponseType = ConvertFrom-DerOid -Value (Get-DerValue -Bytes $Bytes -Element $ResponseBytesFields[0])

            If ($ResponseType -ne '1.3.6.1.5.5.7.48.1.1') {

                Throw "The response type $ResponseType is not a basic OCSP response."

            }

            # BasicOCSPResponse
            $Basic = Get-DerValue -Bytes $Bytes -Element $ResponseBytesFields[1]
            $BasicElement = Read-DerElement -Bytes $Basic -Offset 0
            $BasicFields = @(Get-DerChild -Bytes $Basic -Element $BasicElement)
            $TbsElement = $BasicFields[0]
            $SignatureBits = Get-DerValue -Bytes $Basic -Element $BasicFields[2]

            $Parsed.TbsResponseData = Get-DerEncoded -Bytes $Basic -Element $TbsElement
            $Parsed.SignatureAlgorithm = Get-AlgorithmIdentifier -Bytes $Basic -Element $BasicFields[1]
            $Parsed.Signature = Get-ByteRange -Bytes $SignatureBits -Offset 1 -Count ($SignatureBits.Length - 1)

            If ($BasicFields.Count -gt 3 -and $BasicFields[3].Tag -eq 0xA0) {

                $CertificateSequence = Read-DerElement -Bytes $Basic -Offset $BasicFields[3].ValueOffset

                ForEach ($CertificateElement in @(Get-DerChild -Bytes $Basic -Element $CertificateSequence)) {

                    $Parsed.Certificates.Add([System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Byte[]](Get-DerEncoded -Bytes $Basic -Element $CertificateElement)))

                }

            }

            # ResponseData. Skip the optional [0] version field
            $TbsFields = @(Get-DerChild -Bytes $Basic -Element $TbsElement)
            $Index = 0

            If ($TbsFields[0].Tag -eq 0xA0) {

                $Index = 1

            }

            $ResponderIdElement = $TbsFields[$Index]
            $ResponderIdInner = Read-DerElement -Bytes $Basic -Offset $ResponderIdElement.ValueOffset

            Switch ($ResponderIdElement.Tag) {

                0xA1 {

                    $Parsed.ResponderIdType = 'ByName'
                    $Parsed.ResponderId = Get-DerEncoded -Bytes $Basic -Element $ResponderIdInner

                }

                0xA2 {

                    $Parsed.ResponderIdType = 'ByKey'
                    $Parsed.ResponderId = Get-DerValue -Bytes $Basic -Element $ResponderIdInner

                }

                Default {

                    Throw 'The response contains an invalid responder ID.'

                }

            }

            $Parsed.ProducedAt = ConvertFrom-GeneralizedTime -Value (Get-DerValue -Bytes $Basic -Element $TbsFields[$Index + 1])

            ForEach ($SingleResponseElement in @(Get-DerChild -Bytes $Basic -Element $TbsFields[$Index + 2])) {

                $SingleFields = @(Get-DerChild -Bytes $Basic -Element $SingleResponseElement)
                $CertIdFields = @(Get-DerChild -Bytes $Basic -Element $SingleFields[0])
                $StatusElement = $SingleFields[1]
                $RevocationTime = $Null

                Switch ($StatusElement.Tag) {

                    0x80 {

                        $Status = 'Good'

                    }

                    0xA1 {

                        $Status = 'Revoked'
                        $RevokedFields = @(Get-DerChild -Bytes $Basic -Element $StatusElement)
                        $RevocationTime = ConvertFrom-GeneralizedTime -Value (Get-DerValue -Bytes $Basic -Element $RevokedFields[0])

                    }

                    0x82 {

                        $Status = 'Unknown'

                    }

                    Default {

                        Throw 'The response contains an invalid certificate status.'

                    }

                }

                $NextUpdate = $Null

                For ($k = 3; $k -lt $SingleFields.Count; $k++) {

                    If ($SingleFields[$k].Tag -eq 0xA0) {

                        $NextUpdateElement = Read-DerElement -Bytes $Basic -Offset $SingleFields[$k].ValueOffset
                        $NextUpdate = ConvertFrom-GeneralizedTime -Value (Get-DerValue -Bytes $Basic -Element $NextUpdateElement)

                    }

                }

                $Parsed.SingleResponses.Add([PSCustomObject]@{

                    CertId         = Get-DerEncoded -Bytes $Basic -Element $SingleFields[0]
                    IssuerKeyHash  = Get-DerValue -Bytes $Basic -Element $CertIdFields[2]
                    SerialNumber   = Get-DerValue -Bytes $Basic -Element $CertIdFields[3]
                    Status         = $Status
                    RevocationTime = $RevocationTime
                    ThisUpdate     = ConvertFrom-GeneralizedTime -Value (Get-DerValue -Bytes $Basic -Element $SingleFields[2])
                    NextUpdate     = $NextUpdate

                })

            }

            Return [PSCustomObject]$Parsed

        }

        # Build an OCSP request for one certificate: OCSPRequest > TBSRequest > requestList > Request > CertID. Returns the encoded CertID and request
        Function New-OcspRequest {

            Param (

                [Byte[]]$NameHash,
                [Byte[]]$KeyHash,
                [Byte[]]$Serial

            )

            $CertId = ConvertTo-DerElement -Tag 0x30 -Value ([Byte[]]($Sha1AlgorithmIdentifier + (ConvertTo-DerElement -Tag 0x04 -Value $NameHash) + (ConvertTo-DerElement -Tag 0x04 -Value $KeyHash) + (ConvertTo-DerElement -Tag 0x02 -Value $Serial)))
            $Body = ConvertTo-DerElement -Tag 0x30 -Value (ConvertTo-DerElement -Tag 0x30 -Value (ConvertTo-DerElement -Tag 0x30 -Value (ConvertTo-DerElement -Tag 0x30 -Value $CertId)))

            Return [PSCustomObject]@{

                CertId = $CertId
                Body   = $Body

            }

        }

        # Return a random positive 16-byte serial number
        Function New-RandomSerial {

            $Serial = [Byte[]]::new(16)
            $Random.GetBytes($Serial)
            $Serial[0] = ($Serial[0] -band 0x7F) -bor 0x40
            Return , $Serial

        }

        # Send an OCSP request using HTTP POST and return the response bytes and elapsed time
        Function Invoke-OcspRequest {

            Param (

                [String]$Uri,
                [Byte[]]$Body,
                [Int]$TimeoutSeconds

            )

            $Request = [System.Net.WebRequest]::Create($Uri)
            $Request.Method = 'POST'
            $Request.ContentType = 'application/ocsp-request'
            $Request.Accept = 'application/ocsp-response'
            $Request.Timeout = $TimeoutSeconds * 1000
            $Request.ReadWriteTimeout = $TimeoutSeconds * 1000
            $Request.ContentLength = $Body.Length

            $Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
            $Response = $Null

            Try {

                $RequestStream = $Request.GetRequestStream()

                Try {

                    $RequestStream.Write($Body, 0, $Body.Length)

                }

                Finally {

                    $RequestStream.Close()

                }

                Try {

                    $Response = $Request.GetResponse()

                }

                Catch [System.Net.WebException] {

                    # Some responders, such as Cloudflare, return an OCSP error status (for example internalError) with an HTTP error code. Read the body when it is an OCSP response
                    $ErrorResponse = $_.Exception.Response

                    If ($ErrorResponse -and $ErrorResponse.ContentType -like 'application/ocsp-response*') {

                        $Response = $ErrorResponse
                        Write-Verbose "The responder returned HTTP $([Int]$ErrorResponse.StatusCode) with an OCSP response body."

                    }

                    Else {

                        Throw

                    }

                }

                $Memory = [System.IO.MemoryStream]::new()
                $Response.GetResponseStream().CopyTo($Memory)
                $Stopwatch.Stop()

                Return [PSCustomObject]@{

                    Content   = $Memory.ToArray()
                    ElapsedMs = [Int]$Stopwatch.ElapsedMilliseconds

                }

            }

            Finally {

                If ($Response) {

                    $Response.Close()

                }

            }

        }

        # Return the fraction (0 to 1) of a certificate's validity period that remains
        Function Get-LifetimeRemaining {

            Param (

                [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
                [DateTime]$NowUtc

            )

            $NotAfter = $Certificate.NotAfter.ToUniversalTime()
            $Lifetime = ($NotAfter - $Certificate.NotBefore.ToUniversalTime()).TotalSeconds

            If ($Lifetime -le 0) {

                Return 0

            }

            Return (($NotAfter - $NowUtc).TotalSeconds / $Lifetime)

        }

        # Convert an error code to a signed 32-bit integer. COM can return HRESULT values such as 0x80092013 as unsigned or 64-bit numbers, which overflow a direct [Int] cast
        Function ConvertTo-Int32 {

            Param (

                [Object]$Value

            )

            If ($Null -eq $Value) {

                Return 0

            }

            $Unsigned = [UInt32]([Int64]$Value -band 0xFFFFFFFFL)
            Return [BitConverter]::ToInt32([BitConverter]::GetBytes($Unsigned), 0)

        }

        # Translate an error code to text
        Function Get-ErrorText {

            Param (

                [Int]$Code

            )

            If ($Code -eq 0) {

                Return 'OK'

            }

            Return ('0x{0:X8} {1}' -f $Code, ([System.ComponentModel.Win32Exception]::new($Code)).Message)

        }

        # Return the innermost exception message
        Function Get-InnerMessage {

            Param (

                [System.Exception]$Exception

            )

            While ($Exception.InnerException) {

                $Exception = $Exception.InnerException

            }

            Return $Exception.Message

        }

        # Create an empty result
        Function Get-EmptyResult {

            Param (

                [String]$ComputerName,
                [String]$Uri

            )

            Return [Ordered]@{

                ComputerName                = $ComputerName
                Uri                         = $Uri
                Configuration               = $Null
                ConfigurationStatus         = 'Not checked'
                CASubject                   = $Null
                CAThumbprint                = $Null
                CANotAfter                  = $Null
                ConfiguredSigningThumbprint = $Null
                ConfiguredSigningNotAfter   = $Null
                SerialNumber                = $Null
                SerialNumberSource          = $Null
                ResponseStatus              = 'Not tested'
                CertStatus                  = $Null
                ProducedAt                  = $Null
                ThisUpdate                  = $Null
                NextUpdate                  = $Null
                SignatureAlgorithm          = $Null
                SignatureValid              = $Null
                SignerType                  = $Null
                SignerSubject               = $Null
                SignerThumbprint            = $Null
                SignerNotAfter              = $Null
                SignerDaysRemaining         = $Null
                SignerCertificate           = $Null
                ResponseTimeMs              = $Null
                Result                      = $Null
                Reason                      = $Null

            }

        }

        # Set the result and reason, add the default display properties, and return the result object
        Function Complete-Result {

            Param (

                [System.Collections.Specialized.OrderedDictionary]$Result,
                [System.Collections.Generic.List[String]]$Failures,
                [System.Collections.Generic.List[String]]$Warnings

            )

            If ($Failures.Count -gt 0) {

                $Result.Result = 'Fail'

            }

            ElseIf ($Warnings.Count -gt 0) {

                $Result.Result = 'Warning'

            }

            Else {

                $Result.Result = 'Pass'

            }

            $Result.Reason = (@($Failures) + @($Warnings)) -Join ' '

            $Output = [PSCustomObject]$Result
            $Output.PSObject.TypeNames.Insert(0, 'ADCSTools.OcspResponderTestResult')
            $DisplaySet = [System.Management.Automation.PSPropertySet]::new('DefaultDisplayPropertySet', [String[]]@('ComputerName', 'CASubject', 'ConfigurationStatus', 'ResponseStatus', 'CertStatus', 'SignatureAlgorithm', 'SignatureValid', 'SignerNotAfter', 'Result', 'Reason'))
            $Output | Add-Member -MemberType MemberSet -Name PSStandardMembers -Value ([System.Management.Automation.PSMemberInfo[]]@($DisplaySet))

            Return $Output

        }

        #EndRegion

        #Region Constants

        $SignatureAlgorithms = @{

            '1.2.840.113549.1.1.5'    = @{ Name = 'sha1RSA'; Type = 'RSA'; Hash = 'SHA1' }
            '1.2.840.113549.1.1.11'   = @{ Name = 'sha256RSA'; Type = 'RSA'; Hash = 'SHA256' }
            '1.2.840.113549.1.1.12'   = @{ Name = 'sha384RSA'; Type = 'RSA'; Hash = 'SHA384' }
            '1.2.840.113549.1.1.13'   = @{ Name = 'sha512RSA'; Type = 'RSA'; Hash = 'SHA512' }
            '1.2.840.113549.1.1.10'   = @{ Name = 'RSASSA-PSS'; Type = 'RSAPSS'; Hash = $Null }
            '1.2.840.10045.4.1'       = @{ Name = 'sha1ECDSA'; Type = 'ECDSA'; Hash = 'SHA1' }
            '1.2.840.10045.4.3.2'     = @{ Name = 'sha256ECDSA'; Type = 'ECDSA'; Hash = 'SHA256' }
            '1.2.840.10045.4.3.3'     = @{ Name = 'sha384ECDSA'; Type = 'ECDSA'; Hash = 'SHA384' }
            '1.2.840.10045.4.3.4'     = @{ Name = 'sha512ECDSA'; Type = 'ECDSA'; Hash = 'SHA512' }
            '2.16.840.1.101.3.4.3.17' = @{ Name = 'ML-DSA-44'; Type = 'MLDSA'; Hash = $Null }
            '2.16.840.1.101.3.4.3.18' = @{ Name = 'ML-DSA-65'; Type = 'MLDSA'; Hash = $Null }
            '2.16.840.1.101.3.4.3.19' = @{ Name = 'ML-DSA-87'; Type = 'MLDSA'; Hash = $Null }

        }

        $HashAlgorithmOids = @{

            '1.3.14.3.2.26'          = 'SHA1'
            '2.16.840.1.101.3.4.2.1' = 'SHA256'
            '2.16.840.1.101.3.4.2.2' = 'SHA384'
            '2.16.840.1.101.3.4.2.3' = 'SHA512'

        }

        $HashLengths = @{ SHA1 = 20; SHA256 = 32; SHA384 = 48; SHA512 = 64 }

        $ResponseStatusNames = @{

            0 = 'Successful'
            1 = 'MalformedRequest'
            2 = 'InternalError'
            3 = 'TryLater'
            5 = 'SigRequired'
            6 = 'Unauthorized'

        }

        # AlgorithmIdentifier for SHA-1, used for the CertID hashes (RFC 5019)
        $Sha1AlgorithmIdentifier = [Byte[]]@(0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00)

        $OcspSigningOid = '1.3.6.1.5.5.7.3.9'
        $ClockSkew = [TimeSpan]::FromMinutes(5)

        # Responder signing certificates are short-lived and renewed automatically, so they are reported as a warning only when less than this fraction of their validity period remains
        $SigningLifetimeWarning = 0.2

        #EndRegion

        If ($SkipConfigurationCheck -and $SkipHttpTest) {

            Throw 'The SkipConfigurationCheck and SkipHttpTest parameters cannot be used together.'

        }

        # Load the CA certificates specified on the command line
        $CaCertificates = [System.Collections.Generic.List[Object]]::new()

        ForEach ($Item in $CACertificate) {

            Try {

                If ($Item -is [System.Security.Cryptography.X509Certificates.X509Certificate2]) {

                    $Certificate = $Item

                }

                ElseIf ($Item -is [System.IO.FileInfo]) {

                    $Certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Item.FullName)

                }

                Else {

                    $CertificatePath = (Resolve-Path -LiteralPath ([String]$Item) -ErrorAction Stop).ProviderPath
                    $Certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($CertificatePath)

                }

                $CaCertificates.Add((Get-CertificateDetail -Certificate $Certificate))

            }

            Catch {

                Throw "Unable to load the CA certificate '$Item'. $(Get-InnerMessage -Exception $_.Exception)"

            }

        }

        If ($SkipConfigurationCheck -and $CaCertificates.Count -eq 0) {

            Throw 'The CACertificate parameter is required when SkipConfigurationCheck is specified.'

        }

        # The configuration check requires the OCSPAdmin COM interface from the Online Responder management tools. Responders specified by URL are not checked
        $UseOcspAdmin = $PSCmdlet.ParameterSetName -eq 'ComputerName' -and -Not $SkipConfigurationCheck
        $ToolsError = $Null

        If ($UseOcspAdmin -and $Null -eq [Type]::GetTypeFromProgID('CertAdm.OCSPAdmin')) {

            $ToolsMessage = 'The Online Responder management tools are not installed. Install the RSAT-Online-Responder feature (Windows Server) or the Rsat.CertificateServices.Tools capability (Windows client).'
            $UseOcspAdmin = $False

            If ($CaCertificates.Count -eq 0) {

                # Reported when a host name is processed, so URLs passed to ComputerName can still be tested
                $ToolsError = "$ToolsMessage Alternatively, specify the CACertificate parameter to run the HTTP test only, or the Uri parameter to test a responder by URL."

            }

            Else {

                Write-Warning "$ToolsMessage The configuration check is skipped and only the HTTP test runs."

            }

        }

        # Prepare the serial number to query, if specified
        $SpecifiedSerial = $Null

        If ($SerialNumber) {

            $Hex = $SerialNumber -Replace '[\s:]', ''

            If ($Hex.Length % 2) {

                $Hex = '0' + $Hex

            }

            $SerialBytes = [Byte[]]::new($Hex.Length / 2)

            For ($i = 0; $i -lt $SerialBytes.Length; $i++) {

                $SerialBytes[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16)

            }

            # Remove redundant leading zeros, then add one if needed to keep the DER integer positive
            $Start = 0

            While ($Start -lt ($SerialBytes.Length - 1) -and $SerialBytes[$Start] -eq 0 -and ($SerialBytes[$Start + 1] -band 0x80) -eq 0) {

                $Start++

            }

            $SpecifiedSerial = Get-ByteRange -Bytes $SerialBytes -Offset $Start -Count ($SerialBytes.Length - $Start)

            If ($SpecifiedSerial[0] -band 0x80) {

                $SpecifiedSerial = [Byte[]](@([Byte]0) + $SpecifiedSerial)

            }

        }

        $Sha1 = [System.Security.Cryptography.SHA1]::Create()
        $Random = [System.Security.Cryptography.RandomNumberGenerator]::Create()

    }

    Process {

        If ($PSCmdlet.ParameterSetName -eq 'Uri') {

            $Items = $Uri

        }

        Else {

            $Items = $ComputerName

        }

        ForEach ($Name in $Items) {

            $Server = $Name

            If ($Name -Match '^https?://') {

                # A URL identifies the OCSP endpoint directly, so the configuration check is skipped
                $UriObject = $Null

                If (-Not [Uri]::TryCreate($Name, [UriKind]::Absolute, [Ref]$UriObject)) {

                    Write-Error "'$Name' is not a valid URL."
                    Continue

                }

                $Server = $UriObject.Host
                $TargetUri = $UriObject.AbsoluteUri
                $CheckConfiguration = $False

                # OCSP is normally served over HTTP. Responses are signed, so TLS adds nothing, and validating the responder's own TLS certificate could require an OCSP check of its own. Warn, but test the URL as specified
                If ($UriObject.Scheme -eq 'https') {

                    $HttpUri = [UriBuilder]::new($UriObject)
                    $HttpUri.Scheme = 'http'
                    $HttpUri.Port = -1
                    Write-Warning "$TargetUri uses HTTPS. OCSP responders, including the Microsoft Online Responder, normally use HTTP. Did you mean $($HttpUri.Uri.AbsoluteUri)? Testing the URL as specified."

                }

            }

            Else {

                If ($ToolsError) {

                    Throw $ToolsError

                }

                # Resolve a distinguished name to a DNS host name
                If ($Server -Match '^CN=.+?,DC=') {

                    Try {

                        $Server = [String]([ADSI]"LDAP://$Name").Properties['dNSHostName'].Value

                    }

                    Catch {

                        $Server = $Null

                    }

                    If ([String]::IsNullOrWhiteSpace($Server)) {

                        Write-Error "Unable to resolve a DNS host name for '$Name'."
                        Continue

                    }

                    Write-Verbose "Resolved $Name to $Server."

                }

                $TargetUri = 'http://{0}{1}' -f $Server, $Path
                $CheckConfiguration = $UseOcspAdmin

            }

            #Region Reachability test

            # Without a CA certificate, a valid request cannot be built and the response cannot be validated. Send a request for an unknown CA to confirm the responder is reachable and returns a well-formed OCSP response
            If (-Not $CheckConfiguration -and $CaCertificates.Count -eq 0) {

                $Result = Get-EmptyResult -ComputerName $Server -Uri $TargetUri
                $Failures = [System.Collections.Generic.List[String]]::new()
                $Warnings = [System.Collections.Generic.List[String]]::new()

                $QuerySerial = New-RandomSerial
                $Placeholder = [Byte[]]::new(20)
                $Random.GetBytes($Placeholder)
                $Request = New-OcspRequest -NameHash $Placeholder -KeyHash $Placeholder -Serial $QuerySerial
                $Result.SerialNumber = ConvertTo-HexString -Bytes $QuerySerial
                $Result.SerialNumberSource = 'Random'

                Write-Verbose "No CA certificate was specified. Sending a reachability request to $TargetUri..."

                Try {

                    $Http = Invoke-OcspRequest -Uri $TargetUri -Body $Request.Body -TimeoutSeconds $TimeoutSeconds
                    $Result.ResponseTimeMs = $Http.ElapsedMs
                    $Parsed = Read-OcspResponse -Bytes $Http.Content

                    If ($ResponseStatusNames.ContainsKey($Parsed.ResponseStatus)) {

                        $Result.ResponseStatus = $ResponseStatusNames[$Parsed.ResponseStatus]

                    }

                    Else {

                        $Result.ResponseStatus = "Unknown ($($Parsed.ResponseStatus))"

                    }

                    $Warnings.Add("The responder is reachable and returned a well-formed OCSP response ($($Result.ResponseStatus)) to a request for an unknown CA. No CA certificate was specified, so the response signature and certificate status were not tested. Specify the CACertificate parameter to run the full test.")

                }

                Catch {

                    If ($Null -eq $Result.ResponseTimeMs) {

                        $Result.ResponseStatus = 'No response'
                        $Failures.Add("The HTTP request to $TargetUri failed. $(Get-InnerMessage -Exception $_.Exception)")

                    }

                    Else {

                        $Result.ResponseStatus = 'Invalid'
                        $Failures.Add("The response could not be parsed. $($_.Exception.Message)")

                    }

                }

                Complete-Result -Result $Result -Failures $Failures -Warnings $Warnings
                Continue

            }

            #EndRegion

            #Region Configuration check

            $Configurations = [System.Collections.Generic.List[Object]]::new()
            $ConfigurationError = $Null

            If ($CheckConfiguration) {

                Write-Verbose "Retrieving the Online Responder configuration from $Server..."
                $OcspAdmin = $Null

                Try {

                    $OcspAdmin = New-Object -ComObject CertAdm.OCSPAdmin
                    [Void]$OcspAdmin.GetConfiguration($Server, $True)

                    ForEach ($Configuration in $OcspAdmin.OCSPCAConfigurationCollection) {

                        # Read each configuration separately so one unreadable configuration does not hide the others
                        $Identifier = $Null
                        $ErrorCode = $Null
                        $CaDetail = $Null
                        $SigningDetail = $Null
                        $ReadError = $Null

                        Try {

                            $Identifier = [String]$Configuration.Identifier
                            $ErrorCode = ConvertTo-Int32 -Value $Configuration.ErrorCode
                            $CaDetail = Get-CertificateDetail -Certificate ([System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Byte[]]$Configuration.CACertificate))

                            If ($Configuration.SigningCertificate) {

                                $SigningDetail = Get-CertificateDetail -Certificate ([System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Byte[]]$Configuration.SigningCertificate))

                            }

                        }

                        Catch {

                            $ReadError = Get-InnerMessage -Exception $_.Exception
                            Write-Verbose "Unable to read revocation configuration '$Identifier' on $Server. $ReadError"

                        }

                        $Configurations.Add([PSCustomObject]@{

                            Identifier = $Identifier
                            CA         = $CaDetail
                            Signing    = $SigningDetail
                            ErrorCode  = $ErrorCode
                            ReadError  = $ReadError

                        })

                    }

                    Write-Verbose "Found $($Configurations.Count) revocation configuration(s) on $Server."

                }

                Catch {

                    $ConfigurationError = Get-InnerMessage -Exception $_.Exception
                    Write-Verbose "Unable to retrieve the configuration from $Server. $ConfigurationError"

                }

                Finally {

                    If ($OcspAdmin) {

                        [Void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($OcspAdmin)

                    }

                }

            }

            #EndRegion

            # Decide what to test: each specified CA certificate, or each revocation configuration on the responder
            $Targets = [System.Collections.Generic.List[Object]]::new()

            If ($CaCertificates.Count -gt 0) {

                ForEach ($Ca in $CaCertificates) {

                    $MatchingConfiguration = $Configurations | Where-Object { $_.CA.Certificate.Thumbprint -eq $Ca.Certificate.Thumbprint } | Select-Object -First 1
                    $Targets.Add([PSCustomObject]@{ CA = $Ca; Configuration = $MatchingConfiguration })

                }

            }

            Else {

                ForEach ($Configuration in $Configurations) {

                    $Targets.Add([PSCustomObject]@{ CA = $Configuration.CA; Configuration = $Configuration })

                }

            }

            If ($Targets.Count -eq 0) {

                $Result = Get-EmptyResult -ComputerName $Server -Uri $TargetUri
                $Failures = [System.Collections.Generic.List[String]]::new()
                $Warnings = [System.Collections.Generic.List[String]]::new()

                If ($ConfigurationError) {

                    $Result.ConfigurationStatus = 'Unavailable'
                    $Failures.Add("Unable to retrieve the Online Responder configuration. $ConfigurationError")

                }

                Else {

                    $Result.ConfigurationStatus = 'Not found'
                    $Failures.Add('The responder has no revocation configurations.')

                }

                Complete-Result -Result $Result -Failures $Failures -Warnings $Warnings
                Continue

            }

            ForEach ($Target in $Targets) {

                $Ca = $Target.CA
                $Configuration = $Target.Configuration
                $NowUtc = [DateTime]::UtcNow
                $Failures = [System.Collections.Generic.List[String]]::new()
                $Warnings = [System.Collections.Generic.List[String]]::new()
                $Result = Get-EmptyResult -ComputerName $Server -Uri $TargetUri

                # A configuration whose CA certificate could not be read cannot be tested further
                If ($Null -eq $Ca) {

                    $Result.Configuration = $Configuration.Identifier
                    $Result.ConfigurationStatus = 'Unreadable'
                    $Failures.Add("Unable to read the revocation configuration. $($Configuration.ReadError)")
                    Complete-Result -Result $Result -Failures $Failures -Warnings $Warnings
                    Continue

                }

                $Result.CASubject = $Ca.Certificate.Subject
                $Result.CAThumbprint = $Ca.Certificate.Thumbprint
                $Result.CANotAfter = $Ca.Certificate.NotAfter

                $CaDays = ($Ca.Certificate.NotAfter.ToUniversalTime() - $NowUtc).TotalDays

                If ($CaDays -lt 0) {

                    $Failures.Add('The CA certificate has expired.')

                }

                ElseIf ($CaDays -lt $ExpirationWarningDays) {

                    $Warnings.Add("The CA certificate expires in $([Math]::Floor($CaDays)) days.")

                }

                #Region Configuration results

                If ($CheckConfiguration) {

                    If ($ConfigurationError) {

                        $Result.ConfigurationStatus = 'Unavailable'
                        $Warnings.Add("The configuration check failed. $ConfigurationError")

                    }

                    ElseIf ($Null -eq $Configuration) {

                        $Result.ConfigurationStatus = 'Not found'
                        $Warnings.Add('The responder has no revocation configuration for this CA.')

                    }

                    Else {

                        $Result.Configuration = $Configuration.Identifier

                        If ($Configuration.ReadError) {

                            $Failures.Add("Part of the revocation configuration could not be read. $($Configuration.ReadError)")

                        }

                        If ($Null -ne $Configuration.ErrorCode) {

                            $Result.ConfigurationStatus = Get-ErrorText -Code $Configuration.ErrorCode

                            If ($Configuration.ErrorCode -ne 0) {

                                $Failures.Add("The revocation configuration reports an error: $($Result.ConfigurationStatus.TrimEnd('.')).")

                            }

                        }

                        Else {

                            $Result.ConfigurationStatus = 'Unknown'

                        }

                        If ($Configuration.Signing) {

                            $Result.ConfiguredSigningThumbprint = $Configuration.Signing.Certificate.Thumbprint
                            $Result.ConfiguredSigningNotAfter = $Configuration.Signing.Certificate.NotAfter
                            $SigningDays = ($Configuration.Signing.Certificate.NotAfter.ToUniversalTime() - $NowUtc).TotalDays

                            If ($SigningDays -lt 0) {

                                $Failures.Add('The configured signing certificate has expired.')

                            }

                            ElseIf ((Get-LifetimeRemaining -Certificate $Configuration.Signing.Certificate -NowUtc $NowUtc) -lt $SigningLifetimeWarning) {

                                $Warnings.Add("The configured signing certificate expires in $([Math]::Round($SigningDays, 1)) days, with less than $($SigningLifetimeWarning * 100)% of its validity period remaining. Check that automatic renewal is working.")

                            }

                        }

                        Else {

                            $Failures.Add('The revocation configuration has no signing certificate.')

                        }

                    }

                }

                #EndRegion

                If ($SkipHttpTest) {

                    Complete-Result -Result $Result -Failures $Failures -Warnings $Warnings
                    Continue

                }

                #Region HTTP test

                # Choose the serial number to query
                If ($SpecifiedSerial) {

                    $QuerySerial = $SpecifiedSerial
                    $Result.SerialNumberSource = 'Specified'

                }

                ElseIf ($Configuration -and $Configuration.Signing -and (Test-ByteArrayEqual -First $Configuration.Signing.IssuerName -Second $Ca.SubjectName)) {

                    $QuerySerial = $Configuration.Signing.SerialNumber
                    $Result.SerialNumberSource = 'SigningCertificate'

                }

                Else {

                    $QuerySerial = New-RandomSerial
                    $Result.SerialNumberSource = 'Random'

                }

                $Result.SerialNumber = ConvertTo-HexString -Bytes $QuerySerial

                $Request = New-OcspRequest -NameHash $Sha1.ComputeHash($Ca.SubjectName) -KeyHash $Sha1.ComputeHash($Ca.PublicKey) -Serial $QuerySerial
                $CertId = $Request.CertId

                Write-Verbose "Sending an OCSP request for serial number $($Result.SerialNumber) to $TargetUri..."

                Try {

                    $Http = Invoke-OcspRequest -Uri $TargetUri -Body $Request.Body -TimeoutSeconds $TimeoutSeconds
                    $Result.ResponseTimeMs = $Http.ElapsedMs

                }

                Catch {

                    $Result.ResponseStatus = 'No response'
                    $Failures.Add("The HTTP request to $TargetUri failed. $(Get-InnerMessage -Exception $_.Exception)")
                    Complete-Result -Result $Result -Failures $Failures -Warnings $Warnings
                    Continue

                }

                Try {

                    $Parsed = Read-OcspResponse -Bytes $Http.Content

                }

                Catch {

                    $Result.ResponseStatus = 'Invalid'
                    $Failures.Add("The response could not be parsed. $($_.Exception.Message)")
                    Complete-Result -Result $Result -Failures $Failures -Warnings $Warnings
                    Continue

                }

                If ($ResponseStatusNames.ContainsKey($Parsed.ResponseStatus)) {

                    $Result.ResponseStatus = $ResponseStatusNames[$Parsed.ResponseStatus]

                }

                Else {

                    $Result.ResponseStatus = "Unknown ($($Parsed.ResponseStatus))"

                }

                # Some responders, such as Cloudflare, return internalError for serial numbers they did not issue, so this is only a warning when the serial number is random
                If ($Parsed.ResponseStatus -eq 2 -and $Result.SerialNumberSource -eq 'Random') {

                    $Warnings.Add("The responder returned $($Result.ResponseStatus) for a random serial number. Some responders return this for serial numbers they did not issue. Specify the SerialNumber parameter with the serial number of a certificate issued by the CA to run the full test.")
                    Complete-Result -Result $Result -Failures $Failures -Warnings $Warnings
                    Continue

                }

                If ($Parsed.ResponseStatus -ne 0) {

                    $Failures.Add("The responder returned $($Result.ResponseStatus).")
                    Complete-Result -Result $Result -Failures $Failures -Warnings $Warnings
                    Continue

                }

                $Result.ProducedAt = $Parsed.ProducedAt.ToLocalTime()

                # Find the answer to the question asked. Match the whole CertID first, then the serial number in case the responder used a different hash algorithm
                $SingleResponse = $Parsed.SingleResponses | Where-Object { Test-ByteArrayEqual -First $_.CertId -Second $CertId } | Select-Object -First 1

                If ($Null -eq $SingleResponse) {

                    $SingleResponse = $Parsed.SingleResponses | Where-Object { Test-ByteArrayEqual -First $_.SerialNumber -Second $QuerySerial } | Select-Object -First 1

                }

                If ($Null -eq $SingleResponse) {

                    $Failures.Add('The response does not answer the request: no matching certificate ID was found.')

                }

                Else {

                    $Result.CertStatus = $SingleResponse.Status
                    $Result.ThisUpdate = $SingleResponse.ThisUpdate.ToLocalTime()

                    If ($SingleResponse.NextUpdate) {

                        $Result.NextUpdate = $SingleResponse.NextUpdate.ToLocalTime()

                        If ($SingleResponse.NextUpdate -lt $NowUtc) {

                            $Failures.Add('The response is stale: its NextUpdate time has passed. Check that the responder can retrieve a current CRL.')

                        }

                    }

                    If ($SingleResponse.ThisUpdate -gt $NowUtc.Add($ClockSkew)) {

                        $Warnings.Add('The response ThisUpdate time is in the future. Check the clocks on the responder and this computer.')

                    }

                    # The responder's own signing certificate should be good
                    If ($Result.SerialNumberSource -eq 'SigningCertificate') {

                        If ($SingleResponse.Status -eq 'Revoked') {

                            $Failures.Add('The responder reports its own signing certificate as revoked.')

                        }

                        ElseIf ($SingleResponse.Status -eq 'Unknown') {

                            $Warnings.Add('The responder reports its own signing certificate as unknown.')

                        }

                    }

                }

                # Identify the signer: certificates included in the response first, then the configured signing certificate, then the CA itself
                $Candidates = [System.Collections.Generic.List[Object]]::new()

                ForEach ($ResponseCertificate in $Parsed.Certificates) {

                    $Candidates.Add([PSCustomObject]@{ Detail = (Get-CertificateDetail -Certificate $ResponseCertificate); Source = 'Response' })

                }

                If ($Configuration -and $Configuration.Signing) {

                    $Candidates.Add([PSCustomObject]@{ Detail = $Configuration.Signing; Source = 'Configuration' })

                }

                $Candidates.Add([PSCustomObject]@{ Detail = $Ca; Source = 'CA' })

                $Signer = $Null

                ForEach ($Candidate in $Candidates) {

                    If ($Parsed.ResponderIdType -eq 'ByName') {

                        $IsMatch = Test-ByteArrayEqual -First $Candidate.Detail.SubjectName -Second $Parsed.ResponderId

                    }

                    Else {

                        $IsMatch = Test-ByteArrayEqual -First $Sha1.ComputeHash($Candidate.Detail.PublicKey) -Second $Parsed.ResponderId

                    }

                    If ($IsMatch) {

                        $Signer = $Candidate.Detail
                        Break

                    }

                }

                If ($Null -eq $Signer) {

                    $Failures.Add('Unable to identify the certificate that signed the response.')
                    Complete-Result -Result $Result -Failures $Failures -Warnings $Warnings
                    Continue

                }

                $SignerCertificate = $Signer.Certificate
                $SignerDays = ($SignerCertificate.NotAfter.ToUniversalTime() - $NowUtc).TotalDays
                $Result.SignerSubject = $SignerCertificate.Subject
                $Result.SignerThumbprint = $SignerCertificate.Thumbprint
                $Result.SignerNotAfter = $SignerCertificate.NotAfter
                $Result.SignerDaysRemaining = [Int][Math]::Floor($SignerDays)
                $Result.SignerCertificate = $SignerCertificate

                # Verify the response signature
                $Verification = Test-DerSignature -Data $Parsed.TbsResponseData -Signature $Parsed.Signature -Algorithm $Parsed.SignatureAlgorithm -Signer $Signer
                $Result.SignatureAlgorithm = $Verification.Algorithm
                $Result.SignatureValid = $Verification.Valid

                If ($Verification.Valid -eq $False) {

                    $Failures.Add('The response signature is not valid.')

                }

                ElseIf ($Null -eq $Verification.Valid) {

                    $Warnings.Add("The response signature was not verified. $($Verification.Message)")

                }

                # Confirm the signer is authorized: the CA itself, or a delegated responder certificate issued by the CA
                If ($SignerCertificate.Thumbprint -eq $Ca.Certificate.Thumbprint) {

                    $Result.SignerType = 'CA'

                }

                Else {

                    $Result.SignerType = 'Delegated'

                    If (-Not (Test-ByteArrayEqual -First $Signer.IssuerName -Second $Ca.SubjectName)) {

                        $Failures.Add('The signing certificate was not issued by the CA.')

                    }

                    Else {

                        $IssuerVerification = Test-DerSignature -Data $Signer.TbsCertificate -Signature $Signer.Signature -Algorithm $Signer.SignatureAlgorithm -Signer $Ca

                        If ($IssuerVerification.Valid -eq $False) {

                            $Failures.Add('The signing certificate signature does not verify against the CA certificate.')

                        }

                        ElseIf ($Null -eq $IssuerVerification.Valid) {

                            $Warnings.Add("The signing certificate was not verified against the CA certificate. $($IssuerVerification.Message)")

                        }

                    }

                    $HasOcspSigning = $False
                    $EkuExtension = $SignerCertificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | Select-Object -First 1

                    If ($EkuExtension) {

                        $Eku = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($EkuExtension, $EkuExtension.Critical)
                        $HasOcspSigning = [Bool]($Eku.EnhancedKeyUsages | Where-Object { $_.Value -eq $OcspSigningOid })

                    }

                    If (-Not $HasOcspSigning) {

                        $Failures.Add('The signing certificate does not have the OCSP Signing enhanced key usage.')

                    }

                }

                If ($SignerCertificate.NotBefore.ToUniversalTime() -gt $NowUtc) {

                    $Failures.Add('The signing certificate is not yet valid.')

                }

                ElseIf ($SignerDays -lt 0) {

                    $Failures.Add('The signing certificate has expired.')

                }

                ElseIf ($Result.SignerType -eq 'CA') {

                    # The CA signed the response itself, so the CA certificate threshold applies
                    If ($SignerDays -lt $ExpirationWarningDays) {

                        $Warnings.Add("The signing certificate expires in $($Result.SignerDaysRemaining) days.")

                    }

                }

                ElseIf ((Get-LifetimeRemaining -Certificate $SignerCertificate -NowUtc $NowUtc) -lt $SigningLifetimeWarning) {

                    $Warnings.Add("The signing certificate expires in $([Math]::Round($SignerDays, 1)) days, with less than $($SigningLifetimeWarning * 100)% of its validity period remaining. Check that automatic renewal is working.")

                }

                If ($Result.ConfiguredSigningThumbprint -and $Result.SignerType -eq 'Delegated' -and $SignerCertificate.Thumbprint -ne $Result.ConfiguredSigningThumbprint) {

                    $Warnings.Add('The response was signed by a different certificate than the configured signing certificate.')

                }

                #EndRegion

                Complete-Result -Result $Result -Failures $Failures -Warnings $Warnings

            }

        }

    }

    End {

        $Sha1.Dispose()
        $Random.Dispose()

    }

}

# SIG # Begin signature block
# MIIk6wYJKoZIhvcNAQcCoIIk3DCCJNgCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAmbwGvZalmeGIe
# izDhPBmIQHTHKr2pAt3zM6QBwDFz96CCH6YwggWNMIIEdaADAgECAhAOmxiO+dAt
# 5+/bUOIIQBhaMA0GCSqGSIb3DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQK
# EwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNV
# BAMTG0RpZ2lDZXJ0IEFzc3VyZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBa
# Fw0zMTExMDkyMzU5NTlaMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2Vy
# dCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lD
# ZXJ0IFRydXN0ZWQgUm9vdCBHNDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoC
# ggIBAL/mkHNo3rvkXUo8MCIwaTPswqclLskhPfKK2FnC4SmnPVirdprNrnsbhA3E
# MB/zG6Q4FutWxpdtHauyefLKEdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKy
# unWZanMylNEQRBAu34LzB4TmdDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsF
# xl7sWxq868nPzaw0QF+xembud8hIqGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU1
# 5zHL2pNe3I6PgNq2kZhAkHnDeMe2scS1ahg4AxCN2NQ3pC4FfYj1gj4QkXCrVYJB
# MtfbBHMqbpEBfCFM1LyuGwN1XXhm2ToxRJozQL8I11pJpMLmqaBn3aQnvKFPObUR
# WBf3JFxGj2T3wWmIdph2PVldQnaHiZdpekjw4KISG2aadMreSx7nDmOu5tTvkpI6
# nj3cAORFJYm2mkQZK37AlLTSYW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxB
# YKqxYxhElRp2Yn72gLD76GSmM9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5S
# UUd0viastkF13nqsX40/ybzTQRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+x
# q4aLT8LWRV+dIPyhHsXAj6KxfgommfXkaS+YHS312amyHeUbAgMBAAGjggE6MIIB
# NjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTs1+OC0nFdZEzfLmc/57qYrhwP
# TzAfBgNVHSMEGDAWgBRF66Kv9JLLgjEtUYunpyGd823IDzAOBgNVHQ8BAf8EBAMC
# AYYweQYIKwYBBQUHAQEEbTBrMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdp
# Y2VydC5jb20wQwYIKwYBBQUHMAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNv
# bS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0
# aHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENB
# LmNybDARBgNVHSAECjAIMAYGBFUdIAAwDQYJKoZIhvcNAQEMBQADggEBAHCgv0Nc
# Vec4X6CjdBs9thbX979XB72arKGHLOyFXqkauyL4hxppVCLtpIh3bb0aFPQTSnov
# Lbc47/T/gLn4offyct4kvFIDyE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh65Zy
# oUi0mcudT6cGAxN3J0TU53/oWajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFW
# juyk1T3osdz9HNj0d1pcVIxv76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPF
# mCLBsln1VWvPJ6tsds5vIy30fnFqI2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9z
# twGpn1eqXijiuZQwggW0MIIDnKADAgECAhAOxitIKuZQm69NGxw+uiH/MA0GCSqG
# SIb3DQEBDAUAMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5j
# LjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBDb2RlIFNpZ25pbmcgUlNB
# NDA5NiBTSEEzODQgMjAyMSBDQTEwHhcNMjYwNTE2MDAwMDAwWhcNMjcwODE3MjM1
# OTU5WjCBhjELMAkGA1UEBhMCVVMxEzARBgNVBAgTCkNhbGlmb3JuaWExFjAUBgNV
# BAcTDU1pc3Npb24gVmllam8xJDAiBgNVBAoTG1JpY2hhcmQgTS4gSGlja3MgQ29u
# c3VsdGluZzEkMCIGA1UEAxMbUmljaGFyZCBNLiBIaWNrcyBDb25zdWx0aW5nMFkw
# EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEOooTPiege6mCA4AriPO+Xh3mymiiZ+3k
# kn31uJifB2ojzzfY7VkAVKhgj+rcVBnofnj2b8OhvAJ4YaQ2Iwuc6aOCAgMwggH/
# MB8GA1UdIwQYMBaAFGg34Ou2O/hfEYb7/mF7CIhl9E5CMB0GA1UdDgQWBBQJvGhl
# Ahwi6UKROatrFKBmPLmd5TA+BgNVHSAENzA1MDMGBmeBDAEEATApMCcGCCsGAQUF
# BwIBFhtodHRwOi8vd3d3LmRpZ2ljZXJ0LmNvbS9DUFMwDgYDVR0PAQH/BAQDAgeA
# MBMGA1UdJQQMMAoGCCsGAQUFBwMDMIG1BgNVHR8Ega0wgaowU6BRoE+GTWh0dHA6
# Ly9jcmwzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRHNENvZGVTaWduaW5n
# UlNBNDA5NlNIQTM4NDIwMjFDQTEuY3JsMFOgUaBPhk1odHRwOi8vY3JsNC5kaWdp
# Y2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRDb2RlU2lnbmluZ1JTQTQwOTZTSEEz
# ODQyMDIxQ0ExLmNybDCBlAYIKwYBBQUHAQEEgYcwgYQwJAYIKwYBBQUHMAGGGGh0
# dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBcBggrBgEFBQcwAoZQaHR0cDovL2NhY2Vy
# dHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZEc0Q29kZVNpZ25pbmdSU0E0
# MDk2U0hBMzg0MjAyMUNBMS5jcnQwCQYDVR0TBAIwADANBgkqhkiG9w0BAQwFAAOC
# AgEAbaKnnRcJAMHjuWSc2PG/QhJ0jj4hQVwJIbddYDJNxPmD0cxuuorSiR9gX2nl
# ajqNI9N7Kl+FB3oheRTGh/wp4JgZMpCq0qS0zGJ/N6Js+HmVtbkFaPyYxJMXbIWq
# p9zKkoXtSXkpR6nGZnzYkn3EBcRlu4R6hIJHzM/C2PUztH/Hd4fGIryyD69iHvKx
# zotYdlHHY6+X1ACaQnuCz3TLxs3/CDKhPUXesKcISnXHmm4uCwyVdtGyl7wPuZVk
# +rfCIOeWn+XG5J7L8xwhXCPSJ5fKJ5m8/H5cICLR0I7hI4SUiybE1nG5CZ1hKhbW
# abSfNer1dHH/vSYi80YGXCej/88vZeCGQ9/rrjugsg0yN7WCPqNKjEMTYGWkrt37
# lp4cJqULS+alUbL6x1HBdoBStDE2CFmPivL7cCCtnudqCA6b3XB416/FlRo8t4Lw
# Dc2ty+RDKirWM84Zj3ANTVs5fi43rxClBQwngGdqi5TjriKHGTkEKYRIFTViy6Ie
# JDIboOkCFJU5vM7Curvh4rQnw+aM4CyjwnDwnzwcKQVZC3Iy1T4h/FvmpSgu5ouM
# wjdzaR3cSh4OPDRrfBl1YIOoZEOHcshCaHDC46t8+UyAf70BMlrB7Nj84ORTuKTi
# IlU062VzGeREc1KHJqp/S3/NtArpVUVQEgibRxQ99KJCOV8wggawMIIEmKADAgEC
# AhAIrUCyYNKcTJ9ezam9k67ZMA0GCSqGSIb3DQEBDAUAMGIxCzAJBgNVBAYTAlVT
# MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j
# b20xITAfBgNVBAMTGERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDAeFw0yMTA0Mjkw
# MDAwMDBaFw0zNjA0MjgyMzU5NTlaMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5E
# aWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBDb2Rl
# IFNpZ25pbmcgUlNBNDA5NiBTSEEzODQgMjAyMSBDQTEwggIiMA0GCSqGSIb3DQEB
# AQUAA4ICDwAwggIKAoICAQDVtC9C0CiteLdd1TlZG7GIQvUzjOs9gZdwxbvEhSYw
# n6SOaNhc9es0JAfhS0/TeEP0F9ce2vnS1WcaUk8OoVf8iJnBkcyBAz5NcCRks43i
# CH00fUyAVxJrQ5qZ8sU7H/Lvy0daE6ZMswEgJfMQ04uy+wjwiuCdCcBlp/qYgEk1
# hz1RGeiQIXhFLqGfLOEYwhrMxe6TSXBCMo/7xuoc82VokaJNTIIRSFJo3hC9FFdd
# 6BgTZcV/sk+FLEikVoQ11vkunKoAFdE3/hoGlMJ8yOobMubKwvSnowMOdKWvObar
# YBLj6Na59zHh3K3kGKDYwSNHR7OhD26jq22YBoMbt2pnLdK9RBqSEIGPsDsJ18eb
# MlrC/2pgVItJwZPt4bRc4G/rJvmM1bL5OBDm6s6R9b7T+2+TYTRcvJNFKIM2KmYo
# X7BzzosmJQayg9Rc9hUZTO1i4F4z8ujo7AqnsAMrkbI2eb73rQgedaZlzLvjSFDz
# d5Ea/ttQokbIYViY9XwCFjyDKK05huzUtw1T0PhH5nUwjewwk3YUpltLXXRhTT8S
# kXbev1jLchApQfDVxW0mdmgRQRNYmtwmKwH0iU1Z23jPgUo+QEdfyYFQc4UQIyFZ
# YIpkVMHMIRroOBl8ZhzNeDhFMJlP/2NPTLuqDQhTQXxYPUez+rbsjDIJAsxsPAxW
# EQIDAQABo4IBWTCCAVUwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQUaDfg
# 67Y7+F8Rhvv+YXsIiGX0TkIwHwYDVR0jBBgwFoAU7NfjgtJxXWRM3y5nP+e6mK4c
# D08wDgYDVR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMDMHcGCCsGAQUF
# BwEBBGswaTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEEG
# CCsGAQUFBzAChjVodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRU
# cnVzdGVkUm9vdEc0LmNydDBDBgNVHR8EPDA6MDigNqA0hjJodHRwOi8vY3JsMy5k
# aWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNybDAcBgNVHSAEFTAT
# MAcGBWeBDAEDMAgGBmeBDAEEATANBgkqhkiG9w0BAQwFAAOCAgEAOiNEPY0Idu6P
# vDqZ01bgAhql+Eg08yy25nRm95RysQDKr2wwJxMSnpBEn0v9nqN8JtU3vDpdSG2V
# 1T9J9Ce7FoFFUP2cvbaF4HZ+N3HLIvdaqpDP9ZNq4+sg0dVQeYiaiorBtr2hSBh+
# 3NiAGhEZGM1hmYFW9snjdufE5BtfQ/g+lP92OT2e1JnPSt0o618moZVYSNUa/tcn
# P/2Q0XaG3RywYFzzDaju4ImhvTnhOE7abrs2nfvlIVNaw8rpavGiPttDuDPITzgU
# kpn13c5UbdldAhQfQDN8A+KVssIhdXNSy0bYxDQcoqVLjc1vdjcshT8azibpGL6Q
# B7BDf5WIIIJw8MzK7/0pNVwfiThV9zeKiwmhywvpMRr/LhlcOXHhvpynCgbWJme3
# kuZOX956rEnPLqR0kq3bPKSchh/jwVYbKyP/j7XqiHtwa+aguv06P0WmxOgWkVKL
# QcBIhEuWTatEQOON8BUozu3xGFYHKi8QxAwIZDwzj64ojDzLj4gLDb879M4ee47v
# tevLt/B3E+bnKD+sEq6lLyJsQfmCXBVmzGwOysWGw/YmMwwHS6DTBwJqakAwSEs0
# qFEgu60bhQjiWQ1tygVQK+pKHJ6l/aCnHwZ05/LWUpD9r4VIIflXO7ScA+2GRfS0
# YW6/aOImYIbqyK+p/pQd52MbOoZWeE4wgga0MIIEnKADAgECAhANx6xXBf8hmS5A
# QyIMOkmGMA0GCSqGSIb3DQEBCwUAMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxE
# aWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMT
# GERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDAeFw0yNTA1MDcwMDAwMDBaFw0zODAx
# MTQyMzU5NTlaMGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5j
# LjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNB
# NDA5NiBTSEEyNTYgMjAyNSBDQTEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIK
# AoICAQC0eDHTCphBcr48RsAcrHXbo0ZodLRRF51NrY0NlLWZloMsVO1DahGPNRcy
# bEKq+RuwOnPhof6pvF4uGjwjqNjfEvUi6wuim5bap+0lgloM2zX4kftn5B1IpYzT
# qpyFQ/4Bt0mAxAHeHYNnQxqXmRinvuNgxVBdJkf77S2uPoCj7GH8BLuxBG5AvftB
# dsOECS1UkxBvMgEdgkFiDNYiOTx4OtiFcMSkqTtF2hfQz3zQSku2Ws3IfDReb6e3
# mmdglTcaarps0wjUjsZvkgFkriK9tUKJm/s80FiocSk1VYLZlDwFt+cVFBURJg6z
# MUjZa/zbCclF83bRVFLeGkuAhHiGPMvSGmhgaTzVyhYn4p0+8y9oHRaQT/aofEnS
# 5xLrfxnGpTXiUOeSLsJygoLPp66bkDX1ZlAeSpQl92QOMeRxykvq6gbylsXQskBB
# BnGy3tW/AMOMCZIVNSaz7BX8VtYGqLt9MmeOreGPRdtBx3yGOP+rx3rKWDEJlIqL
# XvJWnY0v5ydPpOjL6s36czwzsucuoKs7Yk/ehb//Wx+5kMqIMRvUBDx6z1ev+7ps
# NOdgJMoiwOrUG2ZdSoQbU2rMkpLiQ6bGRinZbI4OLu9BMIFm1UUl9VnePs6BaaeE
# WvjJSjNm2qA+sdFUeEY0qVjPKOWug/G6X5uAiynM7Bu2ayBjUwIDAQABo4IBXTCC
# AVkwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU729TSunkBnx6yuKQVvYv
# 1Ensy04wHwYDVR0jBBgwFoAU7NfjgtJxXWRM3y5nP+e6mK4cD08wDgYDVR0PAQH/
# BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMIMHcGCCsGAQUFBwEBBGswaTAkBggr
# BgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEEGCCsGAQUFBzAChjVo
# dHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0
# LmNydDBDBgNVHR8EPDA6MDigNqA0hjJodHRwOi8vY3JsMy5kaWdpY2VydC5jb20v
# RGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNybDAgBgNVHSAEGTAXMAgGBmeBDAEEAjAL
# BglghkgBhv1sBwEwDQYJKoZIhvcNAQELBQADggIBABfO+xaAHP4HPRF2cTC9vgvI
# tTSmf83Qh8WIGjB/T8ObXAZz8OjuhUxjaaFdleMM0lBryPTQM2qEJPe36zwbSI/m
# S83afsl3YTj+IQhQE7jU/kXjjytJgnn0hvrV6hqWGd3rLAUt6vJy9lMDPjTLxLgX
# f9r5nWMQwr8Myb9rEVKChHyfpzee5kH0F8HABBgr0UdqirZ7bowe9Vj2AIMD8liy
# rukZ2iA/wdG2th9y1IsA0QF8dTXqvcnTmpfeQh35k5zOCPmSNq1UH410ANVko43+
# Cdmu4y81hjajV/gxdEkMx1NKU4uHQcKfZxAvBAKqMVuqte69M9J6A47OvgRaPs+2
# ykgcGV00TYr2Lr3ty9qIijanrUR3anzEwlvzZiiyfTPjLbnFRsjsYg39OlV8cipD
# oq7+qNNjqFzeGxcytL5TTLL4ZaoBdqbhOhZ3ZRDUphPvSRmMThi0vw9vODRzW6Ax
# nJll38F0cuJG7uEBYTptMSbhdhGQDpOXgpIUsWTjd6xpR6oaQf/DJbg3s6KCLPAl
# Z66RzIg9sC+NJpud/v4+7RWsWCiKi9EOLLHfMR2ZyJ/+xhCx9yHbxtl5TPau1j/1
# MIDpMPx0LckTetiSuEtQvLsNz3Qbp7wGWqbIiOWCnb5WqxL3/BAPvIXKUjPSxyZs
# q8WhbaM2tszWkPZPubdcMIIG7TCCBNWgAwIBAgIQCE/cM09+RU7bww+P+ZIYNTAN
# BgkqhkiG9w0BAQsFADBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQs
# IEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0YW1waW5n
# IFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExMB4XDTI2MDgwNTAwMDAwMFoXDTM3MTEw
# NDIzNTk1OVowYzELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMu
# MTswOQYDVQQDEzJEaWdpQ2VydCBTSEEyNTYgUlNBNDA5NiBUaW1lc3RhbXAgUmVz
# cG9uZGVyIDIwMjYgMTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALZ7
# pvLJ/s1K+NSbTGWz/TjGMPh8CQ6RucZCLv5anHzWJjF/NWJrFIhy24fcpKXlgRik
# y4WAawDfU3YP0BMxt9l3Dm5oCG5Z69AqEN1kgHg2epx+l+lZBcmJCcN0ASURML5u
# FIS80sZsDwO3BSkUxDjLJhBI+qiZP3aixAC/qEGLjsBNlLol9VZ7pfGEXiMlneJI
# C5/YKuizVzNFKZZEeoy/0B8Zm+nzKBgSWG52lCO1w+nCg6XpCtklTJXeIg283hw7
# TmmsZXR+SMbjbrEOvZ3fP2VxIgeR28Y90ZStd3F9VuA5RVynb/whITPAo9b75Zr4
# Ta6Mj3URm26QZYMn/FnbuTegcoRcFEZ9FOqM5T6MTdtr/n74lIT/ug0eeOzmZ6QT
# Fg33otX+bFRsIolvykE1jive4PuESaT8zzVeFWDAMDtozNgLctkGD1ZjkEyZtJrL
# l5ya0m5doH/ScpaZCZVl6pNUOCybMc/kxC6EAmSJY24L0yYKD1Nkddsnb/ItVKi/
# 2nXpQNMu1PT5prW83vV8d67WowuUs0HdY4H8AMLGvdL/WHEj3ZnqMqAQQP9u3Ai9
# t+5eQ02GDwy0ODjdzi0xlp70W+ow63/0++YDEX1M0iwgUHwbrJvfpklkZQvw3+kv
# 3vUPItdwroczk9icflf55W1zOEKAcJVAIXpcMCU9AgMBAAGjggGVMIIBkTAMBgNV
# HRMBAf8EAjAAMB0GA1UdDgQWBBQUyWOKMC7USvtulPPm40B+9ezN4jAfBgNVHSME
# GDAWgBTvb1NK6eQGfHrK4pBW9i/USezLTjAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0l
# AQH/BAwwCgYIKwYBBQUHAwgwgZUGCCsGAQUFBwEBBIGIMIGFMCQGCCsGAQUFBzAB
# hhhodHRwOi8vb2NzcC5kaWdpY2VydC5jb20wXQYIKwYBBQUHMAKGUWh0dHA6Ly9j
# YWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRHNFRpbWVTdGFtcGlu
# Z1JTQTQwOTZTSEEyNTYyMDI1Q0ExLmNydDBfBgNVHR8EWDBWMFSgUqBQhk5odHRw
# Oi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRUaW1lU3RhbXBp
# bmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcmwwIAYDVR0gBBkwFzAIBgZngQwBBAIw
# CwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4ICAQCNxTphHp1SCt+ZrAmAfn0o
# QLFr0mLywSLaDXQIENoyKqxrFbJblzCVP/pkXmwXOdrOpWygLzlT12os5ipDCy35
# RBCg2UMeApEtrfGhz45F4Wt4WGdNdIbRWt3YTYJmpR+b7lr4d7Uwn+H600u4D7Rn
# OGf8Wj4UNgAdZkfHhHv1mx9EVh71SJelcEN/oORSjXzdjfw1iZH9d8Nh/thn6hH2
# 3d+VsPAr6GAYyzSA02nXD1nYLI7Ijmiv+xLCiYC41DSFYL3GhTiy0PxpawPtGRya
# BVGzq+UiTfM8pD7KVyF5aQyWP4KhVGUUTnmm/RlYJoW3TiXA/+t0YcT2oRVBm3JE
# TjajHug2AL+v5jhtKVnd3D0rbHXEu27o+Q8p4sEWPMqKDB+qbceb6T/6WcwTwXmQ
# 9lOCLLYcsQeSWmvKqzpAec9etE14jOQAzLKWdE3w/TCaKtLRaRT7LCkRYVnhA2D7
# 3FLje1O5b3HR5eHs0NzU/+xX7NbEdcofy0W3Wdwd1XOqtlpg/JgwtKfZM5dqO94l
# bUveOiJBI+xZEbGRsMNbXmMREUTgu+Oca7Y73MPWcslIx2VhkSKSXjDbD6rgg39H
# 5Mh7QfieAIjWagkJNt68Yfim6cjEzVSiLSeZfdkr5dtFPTW6jATlWJdYeeDRGCya
# tf8R1hSjzSvdN8yWQPT9gzGCBJswggSXAgEBMH0waTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IENvZGUgU2lnbmluZyBSU0E0MDk2IFNIQTM4NCAyMDIxIENBMQIQDsYrSCrm
# UJuvTRscProh/zANBglghkgBZQMEAgEFAKCBhDAYBgorBgEEAYI3AgEMMQowCKAC
# gAChAoAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwGCisGAQQBgjcCAQsx
# DjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCDBXB9SFMyOZb9vVPbRHsym
# klAnGBibB52OYC+lUKFsHzALBgcqhkjOPQIBBQAERjBEAiBzKt0ox2nwJF3x9yuh
# UpPbpHp/F9e0WtjexL6SPFyRbQIgZqvyzjuM/5l6bx4L/ajcaWVak/YHXIJ3dS/U
# J6SUl2+hggMmMIIDIgYJKoZIhvcNAQkGMYIDEzCCAw8CAQEwfTBpMQswCQYDVQQG
# EwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0
# IFRydXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0Ex
# AhAIT9wzT35FTtvDD4/5khg1MA0GCWCGSAFlAwQCAQUAoGkwGAYJKoZIhvcNAQkD
# MQsGCSqGSIb3DQEHATAcBgkqhkiG9w0BCQUxDxcNMjYxMjIxMTYwMjM4WjAvBgkq
# hkiG9w0BCQQxIgQgaQZgPvSE7hGanc66jLLT3L2sXHasKiJYRoTD1sjpFoQwDQYJ
# KoZIhvcNAQEBBQAEggIAhHcc1IZMH3zrhRWcgljQCTiFsYDhKuSiCtStCwbzTFXI
# WphCCE8HGNhxaRP1DBLs7wdlngJQP6x0hqWXu+qv88HYHHkni905YzoYKQjeca+W
# +dzjFKt+eCdI+KEK58w5xv0jzJbXrv13XgQrI/VFAYYaMTp8BWzXPcdreK4Sku7I
# t7ZErx8Ipx+OulA6mklkGiOqfNb4THZPDDhjKQB6PWbwVElZC7Xc9NtRpxuQX0Wd
# RTpzuCau5FLnngQiqD+uHln2vV4Zp6blLkHwA4/ZXXzgHmWXXV6GiA08zmfADgXW
# 45wSQIaGpXq5ef4xtg0JIbIs7EAKURxxaquWMn3GIhCSoFXj+6niCrSmUpU08RJ0
# q0GSGyUKY4GdH/i4rCPfYfWkTKe+K+Xumpo7DB1gO2LvVRB/O8y2TeSs6lp+mR9p
# RuiThnZqOgB4hosf7pwJ6q981oBmiIEYmGiCGPxE2ZdIYaoVdU6L8z5vfcXZt9BP
# EF8/TUtPvmWxtZ+qc2/umC8mpfYY5YJBaDQc8hEK/oWo4o5ZTpKwn5D6TPISwhRt
# 2D8qNtNfupC66VkcF5hF89gk3WKBrH3eYQKJP+n/VqeRIU1ls03Df/7QQmSEFgvJ
# Qtrm6V/7lVsgE2kyFT1GGn+66+24d/BVkFnNKiu7PjFw6hJI8FRnUVHMO0ZOxCE=
# SIG # End signature block
