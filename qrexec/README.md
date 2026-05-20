# SPECTRE qrexec Transport Layer

## Overview

Evidence transfer between investigation VMs and sys-evi uses QubesOS qrexec —
the kernel-mediated inter-VM RPC framework. This provides:

- **Policy-controlled access**: Only authorized VMs can export evidence
- **No network required**: qrexec operates via Xen shared memory (vchan)
- **Dom0 mediation**: All transfers are governed by dom0 policy
- **Audit trail**: Both sides log the transfer independently

## Components

| File | Location | Purpose |
|------|----------|---------|
| `50-spectre-evidence.policy` | dom0: `/etc/qubes/policy.d/` | Access control policy |
| `qubes.EvidenceExport` | sys-evi template: `/etc/qubes-rpc/` | Service handler (receiver) |

## Installation

### Step 1: Install policy in dom0

```bash
# In dom0 terminal
# Copy from an investigation VM:
qvm-run --pass-io work-osint \
    'cat ~/spectre/qubes-evidence-capture/qrexec/50-spectre-evidence.policy' \
    | sudo tee /etc/qubes/policy.d/50-spectre-evidence.policy

# Verify:
sudo cat /etc/qubes/policy.d/50-spectre-evidence.policy
```

### Step 2: Install service handler in sys-evi template

```bash
# In sys-evi (or its template VM)
sudo cp qubes.EvidenceExport /etc/qubes-rpc/qubes.EvidenceExport
sudo chmod +x /etc/qubes-rpc/qubes.EvidenceExport
```

If sys-evi uses a shared template, install in the template and restart sys-evi.

### Step 3: Test the connection

```bash
# From an investigation VM:
echo "test" | /usr/bin/qrexec-client-vm sys-evi qubes.EvidenceExport

# You should see output from sys-evi's handler (will fail gracefully on "test" input)
```

## Policy Customization

### Adding investigation VMs:

```
# In 50-spectre-evidence.policy, add a line:
qubes.EvidenceExport    +   <vm-name>       sys-evi     allow
```

### Using tags instead of names:

```bash
# In dom0, tag your investigation VMs:
qvm-tags work-osint add investigation
qvm-tags research add investigation

# Then in policy:
qubes.EvidenceExport    +   @tag:investigation    sys-evi     allow
```

### Allowing user confirmation (paranoid mode):

```
# Replace 'allow' with 'ask' — dom0 will prompt on each export:
qubes.EvidenceExport    +   work-osint      sys-evi     ask
```

## Security Model

```
Investigation VM                 dom0                    sys-evi
     │                            │                         │
     │  qrexec-client-vm         │                         │
     │  sends package via ───────▶│ Policy check            │
     │  stdin pipe                │ (50-spectre-*.policy)   │
     │                            │                         │
     │                            │ If ALLOW: ──────────────▶│
     │                            │ route data to           │ qubes.EvidenceExport
     │                            │ sys-evi service         │ receives via stdin
     │                            │                         │ validates + stores
     │                            │ If DENY: ──────────────╳│
     │                            │ connection refused      │
     │                            │                         │
```

Key security properties:
- sys-evi has NO network (`qvm-prefs sys-evi netvm ''`)
- sys-evi cannot initiate transfers to any other VM (policy: deny)
- Data flows one direction only: investigation → sys-evi
- dom0 mediates all transfers but never sees evidence content
- Each transfer is atomic (success or fail, no partial writes)

## Troubleshooting

### "Policy denied"
```bash
# Check dom0 policy:
sudo cat /etc/qubes/policy.d/50-spectre-evidence.policy

# Verify VM names match exactly
qvm-ls | grep -E "work-osint|sys-evi"
```

### "Service not found"
```bash
# In sys-evi, verify service exists:
ls -la /etc/qubes-rpc/qubes.EvidenceExport

# Check it's executable:
file /etc/qubes-rpc/qubes.EvidenceExport
```

### "Connection timeout"
```bash
# Check sys-evi is running:
# In dom0:
qvm-ls sys-evi

# Start if needed:
qvm-start sys-evi
```

### Testing with a real package:
```bash
# In investigation VM, create a test package:
mkdir /tmp/test-export
echo '{"export_id":"test-001","evidence_count":0,"items":[]}' > /tmp/test-export/manifest.json
echo '#!/bin/bash' > /tmp/test-export/verify.sh && echo 'echo "OK"' >> /tmp/test-export/verify.sh
chmod +x /tmp/test-export/verify.sh
tar -czf /tmp/test-package.tar.gz -C /tmp test-export

# Send it:
cat /tmp/test-package.tar.gz | /usr/bin/qrexec-client-vm sys-evi qubes.EvidenceExport

# Check sys-evi received it:
qvm-run --pass-io sys-evi 'cat ~/evidence-vault/receipt-log.jsonl | tail -1 | python3 -m json.tool'
```
