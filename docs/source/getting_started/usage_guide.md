(trustpoint_usage_guide)=

# Trustpoint Usage Guide

Trustpoint provides secure and efficient certificate management. This guide outlines the main stages of using Trustpoint and describes the various ways it can operate in regard to the Issuing Certificate Authority (CA).

## Stages of Trustpoint Operation

Trustpoint operation covers three main stages:

1. **Onboard the device.**
   Onboarding issues an initial certificate (the domain credential) that lets the
   device authenticate to Trustpoint. Two modes exist.

   **User-driven onboarding** is the primary mode and supports:

   | Mechanism | Use |
   |---|---|
   | [Trustpoint Client](https://github.com/Trustpoint-Project/trustpoint-client) | Guided onboarding from a workstation. |
   | Device CLI | Request a domain credential via CMP or EST. |
   | Browser-based onboarding | Complete onboarding in a web browser. |
   | Manual PKCS#12 download | Distribute a PKCS#12 file to the target machine. |
   | OPC UA GDS Push | Register OPC UA servers without traditional onboarding. |

   **Zero-touch onboarding (work in progress)** uses AOKI, an automated onboarding
   protocol for industrial environments.

   ```{note}
   **Using Trustpoint without onboarding.** Many applications do not support
   domain credentials. Trustpoint can therefore issue application certificates
   without prior onboarding. Deactivate **Domain Credential Onboarding** when
   configuring the device.
   ```

2. **Issue and manage application certificates.**
   Trustpoint supports TLS server and client certificates for HTTPS applications,
   OPC UA server and client certificates for OPC UA automation, and generic
   certificates for custom applications. Certificates are issued from the
   configured Issuing CA or Remote CA. Trustpoint manages renewal, revocation, and
   status monitoring.

3. **Distribute certificates via OPC UA GDS Push (experimental).**
   For OPC UA deployments, Trustpoint distributes certificates and trust anchors
   to servers using the OPC UA GDS Push protocol. Register the servers as devices;
   Trustpoint then manages and pushes certificates and CRLs, and the servers
   retrieve and install updated credentials.

## Issuing CA Operating Modes

Trustpoint can be configured to operate in different modes in relation to the Issuing CA. These modes provide flexibility for various environments and security requirements:

1.  **Importing an Issuing CA**  
    - Trustpoint can operate using an external Issuing CA certificate.

    - This configuration is ideal for integrating with existing PKI setups.

    - **Steps to Configure:**  
      - In **PKI > Certificate Authorities > Add Certificate Authority**
      - Select **Import a new Issuing CA from file**
      - You can import an Issuing CA from a file by importing a PKCS#12 file or by importing the key and certificate separately

    - Private-key imports are only available when **Allow imported private keys** is enabled in the Security settings

    - **Use Case:** Issuing certificates in air-gapped environments or when you already have a CA certificate available

    > [!NOTE]
    > Imported private keys are disabled by default. Enable **Allow imported private keys** under **Management \> Settings \> Security** only when importing existing private-key credentials is part of the deployment policy. The feature requires a PKCS#11 crypto backend and PKCS#11-backed application-secret protection. Imported key material is encrypted in the Trustpoint database and is not injected into the HSM token.

2.  **Requesting CA Certificates via PKI Protocols**  
    - Trustpoint can request Issuing CA certificates from a superior Certificate Authority using standard PKI protocols (CMP or EST).

    - This is the recommended approach for obtaining Issuing CA certificates in networked environments.

    - **Steps to Configure:**  
      - In **PKI > Certificate Authorities > Add Certificate Authority**
      - Select **Generate a key-pair and request an Issuing CA certificate**
      - Generate a key pair through the configured crypto backend
      - Use CMP or EST to request an Issuing CA certificate from a superior CA
      - Trustpoint will receive and store the issued CA certificate

    - **Advantages:**  
      - Avoid manual certificate uploads
      - Automated certificate chain management
      - Use existing PKI infrastructure
      - Maintain security by not exposing private keys during import

    - **Use Case:** Obtaining Issuing CA certificates from a central PKI without manual file transfers

3.  **Operating as a Registration Authority (RA)**  
    - Trustpoint can function as an RA, forwarding device certificate requests to an external Issuing CA.

    - Provides the ability to handle large-scale certificate requests efficiently while offloading the actual certificate issuance to a trusted CA.

    - **Steps to Configure:**  
      - In **PKI > Certificate Authorities > Add Certificate Authority**
      - Select CA type **Remote-EST-RA** or **Remote-CMP-RA**
      - Configure the remote CA connection details (host, port, path)
      - Configure authentication method for the remote CA (username, password, or shared secret)

    - **Supported Protocols:**  
      - EST (Enrollment over Secure Transport) with HTTP Basic Auth
      - CMP (Certificate Management Protocol) with shared secret or certificate-based auth

    - **Benefits:**  
      - Enhanced security by separating the RA and CA roles
      - Scalability for large environments
      - Integration with existing PKI infrastructure
      - Centralized device management with distributed certificate issuance

    - **Use Case:** Management of certificate requests from multiple departments while maintaining tight control over the actual certificate issuance process, which is handled by a trusted external CA.

4.  **Operating with Remote-Issuing CAs**  
    - Trustpoint can issue certificates through remote Issuing CAs operated by external organizations.

    - Similar to RA mode, but Trustpoint maintains full control over device onboarding and certificate management.

    - **Steps to Configure:**  
      - In **PKI > Certificate Authorities > Add Certificate Authority**
      - Select CA type **Remote-Issuing-EST** or **Remote-Issuing-CMP**
      - Configure the remote CA connection details
      - Configure authentication method

    - **Use Case:** Organizations that want to offload CA operations entirely while maintaining centralized device management in Trustpoint.

5.  **Self-Generated Root and Issuing CA (Testing Purposes)**  
    - Suitable for development, testing, or non-production environments.

    - Trustpoint can generate its own Root and Issuing CA to simplify testing.

    - **Steps to Configure:**  
      - In **Management > Settings > Security > Advanced security settings**
      - Activate "Enable local auto-generated PKI"
      - Select a key algorithm
      - Click save

    - **Note:** This setup is not recommended for production use.

    - **Use Case:** Testing Trustpoint and its features

## Domains and Issuing CAs

Trustpoint provides flexibility in managing multiple domains, each of which can be configured with its own Issuing CA. This feature is particularly useful for organizations that need to separate certificate management across different departments, environments, or use cases.

### Domain Configuration

- **Domains in Trustpoint**: A domain in Trustpoint represents a logical grouping of devices, applications, or services that require certificate management. Each domain can have its own policies, configurations, and Issuing CA.
- **Separate Issuing CAs per Domain**: Trustpoint allows each domain to be associated with a distinct Issuing CA. This configuration ensures that certificate issuance is tailored to the specific needs of each domain, providing greater control and flexibility.
- **Granular Protocol Selection**: In order to reduce the possible attack surface according to the principle of least privilege, Trustpoint supports selecting which protocols and operations are allowed on a per-domain basis. For instance, the CMP protocol may be enabled to request application certificates via the Trustpoint client.

### Use Cases for Domain and Issuing CA Segregation

1.  **Production Line Segregation**: In a manufacturing facility with multiple production lines, each line can have its own domain and Issuing CA.
2.  **Facility Segregation**: Organizations operating multiple physical facilities can assign separate domains and Issuing CAs to each facility, providing localized certificate management and improving overall security.
3.  **Application-Specific CAs**: For applications with unique security or compliance requirements (e.g. using RSA or ECDSA), a dedicated domain and Issuing CA can be set up to meet these specific needs.

## Truststores

A Truststore is a secure repository that holds trusted certificates, such as Root and Issuing CA certificates, which are used to verify the authenticity of other certificates. In industrial environments, Truststores play a critical role in ensuring that communication between devices, applications, and systems is secure and trusted.

### Managing Truststores in Trustpoint

- **Adding Certificates**: Administrators can add new trusted certificates to the Truststore by importing Root or Issuing CA certificates. This process is essential for maintaining the trust relationships necessary for secure communication.

- **Steps to Add a Truststore**:  
  - Navigate to **PKI \> Truststores**.
  - Click **Add New Truststore**.
  - Define a unique name for the Truststore.
  - Import a certificate file in **PEM** or **PKCS#7** format.
  - Save the Truststore configuration to ensure the new trusted certificates are active and ready for use.

- **IDevID Onboarding**: Truststores can be used to onboard new devices to Trustpoint using their Initial Device Identifier (IDevID) certificate issued by the manufacturer. For this purpose, serial number patterns can be stored in the domain configuration to check the associated IDevID of a request. This enables automated onboarding with manufacturer-backed device identity.

- **Integrating Truststores with Domains**: Truststores can be added to specific Domains, and once configured, they will automatically be provided to devices associated with those Domains. This feature is currently a work in progress (WIP).

> [!NOTE]
> Distribution of truststores through domains is not yet supported.

## Security Considerations

Trustpoint uses a configured crypto backend for Trustpoint-managed signing keys. With the PKCS#11 backend, generated signing authority keys are created on the token and marked non-extractable. Protected imported keys are a separate operator-enabled mode for existing credentials; they are encrypted by application-secret protection in the Trustpoint database and are not injected into the HSM token.

## Backup and Recovery

Trustpoint provides supported backup, restore, migration, and upgrade capabilities.
Administrators should create and verify a current backup before performing an upgrade. Depending on the deployment, recovery may require additional cryptographic material or external components, such as HSM-backed keys, that are not part of the database backup.

Before upgrading Trustpoint:

- Create a current Trustpoint backup.
- Verify that all required cryptographic key material and external HSM backups are available.
- Review the release-specific upgrade and migration notes.
- Verify that the installed version is supported as a source version for the target release.
- Perform the upgrade according to the documented upgrade procedure.

See the [backup guide](../features/management/backups.md) and
[upgrade guide](../features/management/upgrading.rst) for deployment-specific procedures.
