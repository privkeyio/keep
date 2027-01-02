# Keep Enclave Deployment

Deploy Keep on AWS Nitro Enclaves for hardware-isolated signing.

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    AWS Nitro Enclave                    │
│  ┌───────────────────────────────────────────────────┐  │
│  │              keep-enclave binary                   │  │
│  │  • Private keys (memory only)                     │  │
│  │  • Policy engine (amount limits, rate limits)     │  │
│  │  • FROST threshold signing                        │  │
│  │  • PSBT sighash computation                       │  │
│  └───────────────────────────────────────────────────┘  │
│                          ▲                              │
│                          │ vsock                        │
│                          ▼                              │
│  ┌───────────────────────────────────────────────────┐  │
│  │                   Host (EC2)                       │  │
│  │  • Routes requests to enclave                     │  │
│  │  • Verifies attestation                           │  │
│  │  • Never sees private keys                        │  │
│  └───────────────────────────────────────────────────┘  │
│                          │                              │
│                          ▼                              │
│  ┌───────────────────────────────────────────────────┐  │
│  │                    AWS KMS                         │  │
│  │  Key Policy: Decrypt only if PCR0/1/2 match       │  │
│  └───────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────┘
```

Keys live only in enclave memory. With the key policy from [KMS setup](#kms-setup), KMS decrypts only if PCRs match.

## Prerequisites

- AWS account with EC2, KMS, IAM permissions
- AWS CLI configured
- Docker installed
- Nitro SDK binaries, see [keep-enclave/build/README.md](https://github.com/privkeyio/keep/blob/main/keep-enclave/build/README.md)

## Deployment Options

| Method | Best for | Complexity |
|--------|----------|------------|
| **[Enclaver](#using-enclaver)** | Trying it out, no KMS | Low |
| **[CDK (automated)](#automated-deployment-cdk)** | Full AWS integration | Medium |
| **[Manual](#manual-deployment)** | Learning, debugging, custom setups | Higher |

With every method, keys are currently lost when the enclave stops. See [KMS setup](#kms-setup).

---

## Using Enclaver

[Enclaver](https://github.com/edgebitio/enclaver) simplifies enclave builds.

This image does not include `kmstool_enclave_cli`, so the enclave cannot use KMS. The other methods include the tool, but they cannot open sealed keys yet either. See [KMS setup](#kms-setup).

```bash
curl -sL https://github.com/edgebitio/enclaver/releases/latest/download/enclaver-linux-x86_64.tar.gz | tar xz
sudo mv enclaver /usr/local/bin/

docker build -f keep-enclave/build/Dockerfile.local -t keep-enclave:local .
enclaver build -f keep-enclave/enclaver.yaml
```

Deploy to EC2 (use [CDK](#automated-deployment-cdk) or [Manual](#manual-deployment) to provision an instance first):

```bash
docker save keep-enclave:enclave | gzip > keep-enclave.tar.gz
scp -i ~/.ssh/keep-enclave.pem keep-enclave.tar.gz ec2-user@<IP>:~/

# On EC2
docker load < keep-enclave.tar.gz
enclaver run keep-enclave:enclave
```

---

## Automated Deployment (CDK)

Create ECR repository and push enclave image first:

```bash
aws ecr create-repository --repository-name keep-enclave
aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin <account>.dkr.ecr.us-east-1.amazonaws.com
docker build -f keep-enclave/build/Dockerfile.enclave -t keep-enclave:v1.0.0 .
docker tag keep-enclave:v1.0.0 <account>.dkr.ecr.us-east-1.amazonaws.com/keep-enclave:v1.0.0
docker push <account>.dkr.ecr.us-east-1.amazonaws.com/keep-enclave:v1.0.0
```

Deploy infrastructure:

```bash
cd deploy/cdk
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
CDK_DEPLOY_ACCOUNT=<account> CDK_DEPLOY_REGION=us-east-1 cdk deploy -c image_tag=v1.0.0
cd ../..
```

Provisions VPC, ASG, NLB, KMS.

Do not seal keys under the KMS key this stack creates:

- The stack lets the instance role decrypt with it without attestation, so the host could open anything sealed under it. Adding PCR statements to its key policy does not take that permission away.
- `cdk destroy` schedules it for deletion. Once it is deleted, nothing sealed under it can be opened.

[KMS setup](#kms-setup) creates a separate key that requires attestation to decrypt. On a CDK deployment, take the instance role ARN from the `InstanceRoleArn` stack output and compute the PCRs on a machine you trust, by building the EIF from the same image with the same `nitro-cli` version. Check that `nitro-cli describe-eif` on the instance shows the same values, but do not take them from the instance alone: a compromised host could report the PCRs of its own enclave.

## Manual Deployment

### IAM Role

```bash
aws iam create-role --role-name keep-enclave-role \
  --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
aws iam create-instance-profile --instance-profile-name keep-enclave-profile
aws iam add-role-to-instance-profile --instance-profile-name keep-enclave-profile --role-name keep-enclave-role
export EC2_ROLE_ARN=$(aws iam get-role --role-name keep-enclave-role --query 'Role.Arn' --output text)
```

### SSH Key

```bash
aws ec2 create-key-pair --key-name keep-enclave --query 'KeyMaterial' --output text > ~/.ssh/keep-enclave.pem
chmod 400 ~/.ssh/keep-enclave.pem
```

### Launch EC2

```bash
aws ec2 run-instances \
  --image-id ami-0c02fb55956c7d316 \
  --count 1 \
  --instance-type m5.xlarge \
  --enclave-options 'Enabled=true' \
  --key-name keep-enclave \
  --iam-instance-profile Name=keep-enclave-profile \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":20}}]' \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=keep-enclave}]'
```

Note: AMI `ami-0c02fb55956c7d316` is for us-east-1. Find your region's Amazon Linux 2 AMI via `aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/amzn2-ami-hvm-x86_64-gp2 --query 'Parameter.Value' --output text`.

Supported: `m5.xlarge`, `m6i.xlarge`, `c5.xlarge`, `r5.xlarge` (and 2xlarge variants).

### Instance Setup

```bash
ssh -i ~/.ssh/keep-enclave.pem ec2-user@<INSTANCE_IP>

sudo amazon-linux-extras install aws-nitro-enclaves-cli -y
sudo yum install aws-nitro-enclaves-cli-devel docker -y
sudo usermod -aG ne,docker ec2-user
sudo tee /etc/nitro_enclaves/allocator.yaml <<< $'memory_mib: 512\ncpu_count: 2'
sudo systemctl enable --now nitro-enclaves-allocator docker
exit  # Re-login to apply groups
```

## Build Enclave

See [keep-enclave/build/README.md](https://github.com/privkeyio/keep/blob/main/keep-enclave/build/README.md). Produces `keep-enclave.eif` and `pcrs.json`.

PCRs (Platform Configuration Registers) are hashes of the enclave code. They change on rebuild. KMS uses them to restrict decryption to your exact code.

```bash
scp -i ~/.ssh/keep-enclave.pem keep-enclave/build/keep-enclave.eif ec2-user@<IP>:~/
```

## KMS Setup

**Sealed keys do not work yet.** No build can currently open one: the enclave passes AWS credentials to `kmstool_enclave_cli` as environment variables, but the tool only accepts them as command-line flags and exits without them. Changing a sealed key's policy fails for the same reason. The steps below prepare the KMS key and host, but do not make keys survive a restart.

```bash
aws kms create-key --description "Keep Enclave" --tags TagKey=Project,TagValue=keep
export KMS_KEY_ID=<key-id-from-output>
aws kms create-alias --alias-name alias/keep-enclave --target-key-id $KMS_KEY_ID
```

Edit `keep-enclave/build/kms-policy.json`, replace all placeholders:
- `<EC2_INSTANCE_ROLE_ARN>`: Role ARN from IAM setup (use `echo $EC2_ROLE_ARN`)
- `<KMS_ADMIN_ROLE_ARN>`: Your IAM user/role ARN for key administration
- `<REGION>`: AWS region (e.g., `us-east-1`)
- `<ACCOUNT_ID>`: Your AWS account ID
- `<KMS_KEY_ID>`: Key ID from above
- `<PCR0_VALUE>`, `<PCR1_VALUE>`, `<PCR2_VALUE>`: From `pcrs.json` after build

```bash
aws kms put-key-policy --key-id $KMS_KEY_ID --policy-name default \
  --policy file://keep-enclave/build/kms-policy.json
```

Before each KMS call the enclave asks the host for AWS credentials on vsock port 8003. This repo does not include a host service that answers, and neither the CDK nor the manual deployment sets one up.

The KMS call itself goes through a proxy on the host, on vsock port 8000. The CDK sets this up. The manual deployment does not, so start the proxy service that comes with `aws-nitro-enclaves-cli`, which forwards that port to KMS in the instance's region:

```bash
sudo systemctl enable --now nitro-enclaves-vsock-proxy.service
```

The proxy exits unless `/etc/nitro_enclaves/vsock-proxy.yaml` allows `kms.<REGION>.amazonaws.com` on port 443. Check that your region is in the installed file, and add it if not.

KMS opens sealed keys only. A key made with `generate-key` exists only in enclave memory and is lost when the enclave stops, whichever build you use. It cannot be exported or sealed.

No `keep` command seals a key or imports a sealed one. `keep enclave import-key` sends the key in plaintext, which the enclave refuses unless it is built with the test-only `allow-plaintext-import` feature. Sealing takes your own code: a `KmsProvider` that calls KMS, then `EnvelopeEncryption::encrypt_for_enclave` and `EnclaveClient::import_encrypted_key`. The only provider in this repo is `MockKmsProvider`, which is for tests and does not use KMS. Never seal a real key with it.

The policy above lets the instance role call `kms:Encrypt` from the host, but allows `kms:GenerateDataKey` and `kms:Decrypt` only with attestation. If your sealing code gets `AccessDeniedException`, do not loosen those conditions: make the data key locally and wrap it with `kms:Encrypt`.

When you seal a key:

- Do it on a machine you trust, not on the enclave's host, since sealing handles the key in the clear. The policy above lets only the instance role call `kms:Encrypt`, so add a separate role for that machine with `kms:Encrypt` and nothing else.
- Use no KMS encryption context. The enclave does not send one, so it could not decrypt the data key.
- Pass the policy as a postcard-encoded `PolicyConfig` with at least one policy. `encrypt_for_enclave` does not check this, but the enclave refuses anything else.

Keep an independent offline backup of any key you seal. A sealed copy is not a backup: if the KMS key is deleted, it can never be opened.

## Run Enclave

```bash
nitro-cli run-enclave --eif-path ~/keep-enclave.eif --memory 512 --cpu-count 2
nitro-cli describe-enclaves  # Note EnclaveCID (usually 16)
```

Debug mode (PCR0 = zeros, insecure):
```bash
nitro-cli run-enclave --eif-path ~/keep-enclave.eif --memory 512 --cpu-count 2 --debug-mode
nitro-cli console --enclave-id <id>  # View logs
```

Stop: `nitro-cli terminate-enclave --all`

## CLI Commands

A key made with `generate-key` is lost for good when the enclave stops, so do not send funds to it.

```bash
keep enclave verify --cid 16 --pcr0 <hex> --pcr1 <hex> --pcr2 <hex>   # Verify attestation against pcrs.json
keep enclave generate-key --name mykey --cid 16                 # Generate key in enclave, lost when it stops
keep enclave import-key --name enclavekey --from-vault vaultkey --cid 16   # Refused by normal builds
keep enclave sign --key mykey --message <hex> --cid 16
```

`verify` fails unless all three PCRs are given, since they are what bind the AWS-signed attestation to your image. `--insecure-no-pcrs` checks only the certificate chain and nonce, for development.

Policy example (enforced inside enclave):

```rust
PolicyRule::MaxAmountSats(1_000_000)  // 0.01 BTC limit
PolicyRule::MaxPerHour(10)            // Rate limit
```

The amount, fee and address rules judge what the enclave reads from a PSBT it analyzes, never what the host says about a request. A raw `Sign` message and a FROST message are opaque to the enclave, so they fail `MaxAmountSats`, `AddressAllowlist` and `AddressBlocklist`, and a failed rule acts as it would for a PSBT that broke it: under a `Deny` policy the request is denied, under `RequireApproval` it is refused with "Requires approval", and under `Allow` evaluation moves on to the next policy. A `MaxFeeSats` anywhere in the policy, whatever its action and however it is nested, refuses every raw message and FROST message, since they may pay any fee. The rate, `AllowedHours` and `BlockWeekends` rules judge them as they judge a PSBT. To spend under amount, fee or address rules, sign a PSBT with a `SignPsbt` request (`EnclaveClient::sign_psbt`). No request carries an event kind the enclave can read, so `AllowedEventKinds` fails every request, a PSBT included.

A FROST share is imported sealed with its policy, the same way as a wallet key: seal the serialized key package with `EnvelopeEncryption::encrypt_for_enclave` and import it with `EnclaveClient::import_encrypted_frost_key`, which sends the public key package alongside in the clear. The first sealed key imported, wallet or FROST, sets the enclave's policy, and a key sealed to any other policy is refused. Both FROST rounds are held to that policy, and round 2 judges it again before making the share, so sessions opened together cannot all be signed past a rate limit; a session the policy refuses is closed. A FROST message is judged like a raw `Sign` message, as described above. Plaintext `ImportFrostKey`, like `ImportKey`, is refused unless the enclave is built with the test-only `allow-plaintext-import` feature.

A sealed policy can be changed only if the key was sealed with a warden: seal it with `EnvelopeEncryption::encrypt_for_enclave_with_warden`, naming the warden's BIP340 public key, which starts the blob at epoch 0. To move the blob to a new policy, the warden signs `keep_enclave_host::policy_update_message(&blob, &sealed_policy_hash(Some(&next), &policy))`, where `next` is the warden at the blob's epoch plus one, and the host sends the blob, the new policy and the signature with `EnclaveClient::update_sealed_policy`. The enclave checks the signature and the epoch, seals the key again to the new policy inside the enclave, and returns the new blob. The running enclave keeps its policy; the new one applies after a restart that imports the new blob. The epoch sits inside the sealed blob, so the warden has to track it, or find it by comparing the blob's `policy_hash` with `sealed_policy_hash` at epochs 0, 1 and so on. The message hashes the whole blob it moves, so a signature cannot move any other, and sealing the same move again gives the same blob. A key sealed without a warden keeps its policy for good. This is not rollback protection: the enclave has no storage and KMS keeps no counter, so the old blob still opens to its old policy, and a host that kept it can load it after a restart. The loosest policy a warden ever signed for a key therefore bounds it, and loosening a policy cannot be taken back. The first blob loaded sets the policy for the whole enclave, so update every blob an enclave loads together.

Rate limits count each Sign or SignPsbt request a key signs (a PSBT counts once, however many inputs it signs) and each FROST signature share it makes, against the key's public key (a FROST share's group key) rather than the name it was imported under. The enclave keeps no count across restarts, so it cannot know what a key signed before it last started; it treats every rate limit as used up when a policy is loaded, which every launch needs before it can sign, and refills from there. A restart therefore buys nothing beyond the normal refill, at the cost of a wait after every launch: `MaxPerHour(10)` allows its first signature six minutes after the policy is loaded and its full ten an hour after. Each running enclave keeps its own count, so the limits bound one enclave, not every enclave that can unseal the key.

## Local Development

Mock mode (no security, dev only). `--local` refuses to run unless `KEEP_ENCLAVE_MOCK=1` is set.
```bash
export KEEP_ENCLAVE_MOCK=1
keep enclave generate-key --name test --local
keep enclave sign --key test --message <hex> --local
```

QEMU emulation (vsock testing, no real attestation):
```bash
qemu-system-x86_64 -M nitro-enclave,vsock=parent -kernel keep-enclave.eif -m 512 -nographic --enable-kvm
```

## Troubleshooting

| Error | Fix |
|-------|-----|
| `Enclave boot failed` | Increase `--memory` |
| `No enclave support` | Use Nitro-capable instance |
| `Resource busy` | `nitro-cli terminate-enclave --all` |
| `AccessDeniedException` | PCR mismatch: put the PCRs from your image build in the KMS policy, and check that the enclave is not in debug mode. Do not remove or loosen the PCR conditions, they are what stops the host from decrypting |
| Vsock failed | Check `nitro-cli describe-enclaves`, verify CID |

Debug mode KMS: set PCR0, PCR1 and PCR2 to 96 zeros each in policy, only on a separate test key that protects nothing real.

## Security Notes

- PCRs change on rebuild; update KMS policy each time
- Debug mode sets PCR0=0; bypasses attestation; never in prod
- Keys are lost on restart: `generate-key` keys always, and sealed keys cannot be opened yet (see [KMS setup](#kms-setup))
- Host can't decrypt with the key from KMS setup, whose policy requires matching PCRs. It can with the key the CDK creates
- No network in enclave; host proxies KMS

## Checklist

- [ ] Runs without `--debug-mode`
- [ ] Attestation passes
- [ ] KMS works with real PCRs (not possible yet, see [KMS setup](#kms-setup))
- [ ] Signing works
- [ ] Policy enforced
- [ ] Keys survive restart (not possible yet)
- [ ] Wrong PCRs fail decrypt (not testable yet, every decrypt fails)
