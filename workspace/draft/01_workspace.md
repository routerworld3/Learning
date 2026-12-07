**AD Connector lets WorkSpaces use your existing Active Directory for sign-in and directory operations.** Your **AWS Managed Microsoft AD remains the place that stores users, groups, passwords, computer accounts and Group Policies**. AD Connector forwards requests to it; it does not create another AD domain or synchronize a second copy of your users. [AWS Directory Service](https://docs.aws.amazon.com/directoryservice/latest/admin-guide/directory_ad_connector.html?utm_source=chatgpt.com)

Your last sentence was cut off, so the configuration below assumes **WorkSpaces Personal connecting to AWS Managed Microsoft AD in another VPC**.

| Component | Its job |
|---|---|
| **AWS Managed Microsoft AD** | The actual Active Directory, including domain controllers and AD DNS |
| **AD Connector** | AWS-managed gateway connecting WorkSpaces to that existing directory |
| **WorkSpace** | User A’s desktop, joined to the existing AD domain |
| **Image / bundle** | Defines the desktop’s starting software and hardware configuration |

For your separate-VPC layout, AWS documents this architecture:

```mermaid
flowchart TD
    S["WorkSpaces service"]

    subgraph B["VPC B: WorkSpaces"]
        C["AD Connector across two AZs"]
        W["User A's Personal WorkSpace"]
    end

    T["Transit Gateway or VPC peering"]

    subgraph A["VPC A: Shared services"]
        D["Existing AWS Managed Microsoft AD"]
    end

    S -->|"Authentication and directory requests"| C
    C -->|"Requests to existing AD"| T
    W -->|"DNS, domain communication and Group Policy"| T
    T --> D
```

**Place AD Connector in the WorkSpaces VPC.** Your existing Managed AD stays in its shared-services VPC. AWS specifically supports this pattern using Transit Gateway or VPC peering. AD Connector and its associated WorkSpaces must be in the same VPC. [Best Practices for Deploying WorkSpaces](https://docs.aws.amazon.com/whitepapers/latest/best-practices-deploying-amazon-workspaces/scenario-5-aws-microsoft-ad-using-a-shared-services-virtual-private-cloud-vpc.html?utm_source=chatgpt.com)

The two connections matter: AD Connector handles service-side directory requests, while the **WorkSpace itself also needs connectivity to the domain controllers** for normal Windows domain operations. Opening connectivity only from the connector is insufficient. [AWS Directory Service](https://docs.aws.amazon.com/directoryservice/latest/admin-guide/ad_connector_getting_started.html?utm_source=chatgpt.com)

To configure this:

1. **Connect the two VPCs privately.**  
   Configure TGW or peering routes in both directions. Allow the required traffic through security groups, network ACLs and any intervening firewall. Use two private subnets in different Availability Zones for the AD Connector and WorkSpaces deployment. [Best Practices for Deploying WorkSpaces](https://docs.aws.amazon.com/whitepapers/latest/best-practices-deploying-amazon-workspaces/scenario-5-aws-microsoft-ad-using-a-shared-services-virtual-private-cloud-vpc.html?utm_source=chatgpt.com)

2. **Prepare an account and OU in your existing Managed AD.**  
   Create a dedicated account, such as `svc-workspaces-adc`. Delegate permission to read users/groups and create/join computer accounts in a dedicated **WorkSpaces organizational unit (OU)**. With AWS Managed Microsoft AD, create and delegate that OU beneath the customer-managed portion of the directory; you cannot delegate at the domain root. [AWS Directory Service](https://docs.aws.amazon.com/directoryservice/latest/admin-guide/ad_connector_getting_started.html?utm_source=chatgpt.com)

3. **Create AD Connector in the WorkSpaces VPC.**  
   In AWS Directory Service, choose **Set up directory → AD Connector**. Supply your existing directory’s details. The following values are illustrative:

   | Configuration field | Example / what to select |
   |---|---|
   | Directory DNS name | Existing domain, such as `ad.example.com` |
   | NetBIOS name | Existing short domain name, such as `EXAMPLE` |
   | DNS server addresses | The two DNS IP addresses shown for your existing Managed AD |
   | Service account username | `svc-workspaces-adc` |
   | Service account password | That account’s existing AD password |
   | VPC | **WorkSpaces VPC B** |
   | Subnets | Two private subnets in different AZs |

   The DNS servers must be reachable from both subnets and resolve the domain’s AD service records. Although some AWS screens describe an “on-premises directory,” this same pattern works with your AWS Managed Microsoft AD. [Amazon WorkSpaces](https://docs.aws.amazon.com/workspaces/latest/adminguide/launch-workspace-ad-connector.html?utm_source=chatgpt.com)

4. **Register the connector with WorkSpaces.**  
   Once the connector is **Active**, open **WorkSpaces → Directories → Create directory**, select **Personal → AWS Directory Service**, and select the **AD Connector directory**. Choose the two WorkSpaces subnets and register it. [Amazon WorkSpaces](https://docs.aws.amazon.com/workspaces/latest/adminguide/register-deregister-directory.html?utm_source=chatgpt.com)

5. **Select the OU and launch a test desktop.**  
   Open the registered directory’s **Target domain and organizational unit → Edit** and select the OU you prepared. Launch a WorkSpace for an existing AD user, such as `user-a`. Verify sign-in, domain membership, placement of the computer account in that OU, and Group Policy application. [Amazon WorkSpaces](https://docs.aws.amazon.com/workspaces/latest/adminguide/select-ou.html?utm_source=chatgpt.com)

For firewall configuration, distinguish these requirements:

| Connection | Required consideration |
|---|---|
| **AD Connector → AD DNS/domain controllers** | Minimum: TCP/UDP **53, 88 and 389** |
| **WorkSpaces → domain controllers** | Full Windows domain requirements, including DNS, Kerberos, LDAP, SMB, RPC/dynamic RPC and time synchronization |

The connector’s three minimum ports are **not the complete WorkSpaces port list**. Use AWS’s [WorkSpaces port requirements](https://docs.aws.amazon.com/workspaces/latest/adminguide/workspaces-port-requirements.html) for the desktop rules. [AWS Directory Service](https://docs.aws.amazon.com/directoryservice/latest/admin-guide/ad_connector_getting_started.html?utm_source=chatgpt.com)

For `user-a`, you therefore keep **one account in your existing Managed AD**. The connector enables WorkSpaces to use that account, and the desktop joins that same domain. Whether the desktop is persistent is a WorkSpaces deployment choice; AD Connector handles the directory connection.
