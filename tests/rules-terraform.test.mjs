import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const RULE_ID = 'terraform/public-bucket-acl';

test('detects all supported public S3 ACL values', async (t) => {
  const values = ['public-read', 'public-read-write', 'website'];

  for (const value of values) {
    const result = await scanTree(t, {
      'main.tf': `resource "aws_s3_bucket" "example" {
  acl = "${value}"
}`,
    });

    const findings = byRule(result, RULE_ID);

    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity, 'critical');
    assert.equal(findings[0].line, 2);
  }
});

test('detects disabled public ACL blocking', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket_public_access_block" "example" {
  bucket = "example"
  block_public_acls = false
}`,
  });

  const findings = byRule(result, RULE_ID);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 3);
});

test('does not flag a private bucket ACL', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket" "example" {
  acl = "private"
}`,
  });

  assert.equal(byRule(result, RULE_ID).length, 0);
});

test('does not flag a public access block with all settings enabled', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket_public_access_block" "example" {
  block_public_acls = true
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
}`,
  });

  assert.equal(byRule(result, RULE_ID).length, 0);
});

test('does not inspect non-Terraform files', async (t) => {
  const result = await scanTree(t, {
    'example.txt': 'acl = "public-read"',
  });

  assert.equal(byRule(result, RULE_ID).length, 0);
});

test('only reads real assignments', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `# acl = "public-read"
/* acl = "public-read"
   acl = "website" */ locals { note = "acl = public-read" }
resource "aws_s3_bucket" "logs" {
  bucket_acl  = "public-read"
  description = "{ acl = \\"public-read\\""
  acl         = var.acl == "public-read" ? "private" : "private"
  policy      = <<-EOT
    acl = "public-read"
  EOT
  acl = "private" // acl = "public-read"
}
`,
  });
  assert.deepEqual(byRule(result, RULE_ID), []);
});

test('ties block_public_acls to its own resource', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_s3_bucket_public_access_block" "a" { block_public_acls = false }
module "bucket" {
  block_public_acls = false
}
resource "aws_s3_bucket_public_access_block" "b"  {
  bucket            = "\${var.name}"
  block_public_acls = false
}
resource "aws_s3_bucket_acl" "c" { acl = "public-read" }
`,
  });
  assert.deepEqual(byRule(result, RULE_ID).map((f) => [f.line, f.column]), [[1, 52], [7, 3], [9, 36]]);
});

test('reports a public ACL that goes to a module or an object', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `module "bucket" {
  source = "terraform-aws-modules/s3-bucket/aws"
  acl    = "public-read"
}
resource "aws_s3_object" "page" {
  acl = "public-read"
}
`,
  });
  assert.deepEqual(byRule(result, RULE_ID).map((f) => f.line), [3, 6]);
});

const IMDS_RULE_ID = 'terraform/imds-v1-allowed';

test('detects http_tokens = "optional" in aws_instance and aws_launch_template', async (t) => {
  for (const resource of ['aws_instance', 'aws_launch_template']) {
    const result = await scanTree(t, {
      'main.tf': `resource "${resource}" "example" {
  metadata_options {
    http_tokens = "optional"
  }
}
`,
    });

    const findings = byRule(result, IMDS_RULE_ID);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity, 'error');
    assert.equal(findings[0].line, 3);
    assert.equal(findings[0].column, 5);
    assert.match(findings[0].message, new RegExp(resource));
    assert.match(findings[0].message, /IMDSv1/);
  }
});

test('detects single-line metadata_options allowing IMDSv1', async (t) => {
  const result = await scanTree(t, {
    'main.tf': 'resource "aws_instance" "web" { metadata_options { http_tokens = "optional" } }\n',
  });

  const findings = byRule(result, IMDS_RULE_ID);
  assert.deepEqual(findings.map((f) => [f.line, f.column]), [[1, 52]]);
});

test('does not flag http_tokens = "required"', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "example" {
  metadata_options {
    http_tokens = "required"
  }
}
resource "aws_launch_template" "example" {
  metadata_options {
    http_tokens = "required"
  }
}
`,
  });

  assert.deepEqual(byRule(result, IMDS_RULE_ID), []);
});

test('does not inspect non-Terraform files for IMDSv1', async (t) => {
  const result = await scanTree(t, {
    'example.txt': `resource "aws_instance" "example" {
  metadata_options {
    http_tokens = "optional"
  }
}
`,
  });

  assert.deepEqual(byRule(result, IMDS_RULE_ID), []);
});

test('ignores IMDSv1 settings in comments, strings and heredocs', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "example" {
  # metadata_options { http_tokens = "optional" }
  /* metadata_options {
       http_tokens = "optional"
     } */
  user_data = <<-EOT
    metadata_options {
      http_tokens = "optional"
    }
  EOT
  metadata_options {
    # http_tokens = "optional"
    /* http_tokens = "optional" */
    note             = "http_tokens = \\"optional\\""
    fake_http_tokens = "optional"
    http_tokens      = var.tokens == "optional" ? "required" : "required" // http_tokens = "optional"
  }
}
`,
  });

  assert.deepEqual(byRule(result, IMDS_RULE_ID), []);
});

test('ties metadata_options to aws_instance and aws_launch_template', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_other" "example" {
  metadata_options {
    http_tokens = "optional"
  }
}
resource "metadata_options" "fake" {
  http_tokens = "optional"
}
module "ec2" {
  metadata_options {
    http_tokens = "optional"
  }
}
metadata_options {
  http_tokens = "optional"
}
resource "aws_instance" "outside_block" {
  http_tokens = "optional"
  fake_metadata_options {
    http_tokens = "optional"
  }
  root_block_device {
    metadata_options {
      http_tokens = "optional"
    }
  }
  metadata_options {
    nested {
      http_tokens = "optional"
    }
  }
}
`,
  });

  assert.deepEqual(byRule(result, IMDS_RULE_ID), []);
});

test('handles hyphenated heredoc delimiters before metadata_options', async (t) => {
  const result = await scanTree(t, {
    'main.tf': `resource "aws_instance" "example" {
  user_data = <<-END-SCRIPT
    echo hello
  END-SCRIPT
  metadata_options {
    http_tokens = "optional"
  }
}
`,
  });

  const findings = byRule(result, IMDS_RULE_ID);
  assert.deepEqual(findings.map((f) => [f.line, f.column]), [[6, 5]]);
});

test('caps IMDSv1 findings per file and reports the limit', async (t) => {
  const blocks = (count) => Array.from({ length: count }, (_, i) => (
    `resource "aws_instance" "i_${i}" {\n  metadata_options {\n    http_tokens = "optional"\n  }\n}`
  )).join('\n');
  const exact = await scanTree(t, { 'main.tf': `${blocks(100)}\n` });
  assert.equal(byRule(exact, IMDS_RULE_ID).length, 100);
  assert.deepEqual(exact.incomplete, []);

  const over = await scanTree(t, { 'main.tf': `${blocks(105)}\n` });
  assert.equal(byRule(over, IMDS_RULE_ID).length, 100);
  assert.deepEqual(over.incomplete.map((entry) => entry.code), ['finding-limit']);
});
