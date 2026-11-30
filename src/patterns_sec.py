"""Hard-coded secrets patterns (AWS). See src/common.py for the framework and labelling rule.

A module has this defect when a credential (password, access key, API token)
is written as a literal in the configuration, or is copied in plain text into a
setting that the cited AWS page says must not hold secrets (environment
variables, user data, a String parameter, a repository URL). The secure forms
hold only a pointer (secret name or ARN, parameter name) and let the service
read the secret at run time.

In the compound modules the main resource takes the value from a second
resource, an SSM parameter declared in the same module, and that parameter
decides the outcome. In the secure module it holds only a pointer (the ARN of a
secret created outside the module) or a value that is not secret. In c01 it is
a SecureString parameter that holds a literal credential and in c02 a String
parameter that holds one; in both the literal is written in the module and its
plain-text value reaches the setting that the cited AWS page says must not hold
secrets. All secrets below are made up.
"""

from __future__ import annotations

from .common import Pattern

PW1 = "Kp9#vTq2!Lm4zR8w"
PW2 = "Wm4!rT8zQ2#vLk6p"
PW_URL = "Kp9vTq2Lm4zR8wXc"
PW_URL2 = "Wm4rT8zQ2vLk6pYb"
AKID = "AKIA5Q7R2XW4LMNB8TZC"
SAK = "q8Vt3Lm9Xr2Nw7Kp4Zs6Hd1Bf5Jc0Gy8Ue3Ra7T/"
API_TOKEN = "tok_9f3KqZ7wVt2LmX8RcY4bN6sD1hJ5"
BB_TOKEN = "ATBBq7Lx2Vn9Rk4Tw8Zc3Mf6Hd1Yp5Gs0Ej2"
NPM_TOKEN = "npm_4Kq9Zr2LwXv7Tn8Bc3Md6Yf1Hs5Gj0Pe"
SECRET_ARN = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:orders/db-credentials-Ab12Cd"
CMS_SECRET_ARN = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:web/cms-api-token-Ef34Gh"

SSM_TYPES = "https://docs.aws.amazon.com/systems-manager/latest/userguide/what-is-a-parameter.html#parameter-type-securestring"
EC2_USERDATA = "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html"


REF = "aws_ssm_parameter.src.value"
PARAM_NOTE = (
    "The main resource takes this value from an aws_ssm_parameter declared in the same module, and the "
    "parameter decides. In the secure module it holds only a pointer or a value that is not secret. In c01 "
    "it is a SecureString parameter that holds a literal credential and in c02 a String parameter that holds "
    "one; the literal is written in the module and its plain-text value (the provider's value attribute) "
    "reaches the main resource. "
)
TF_SSM = "https://registry.terraform.io/providers/hashicorp/aws/5.100.0/docs/resources/ssm_parameter"


def _param(form: str, pname: str, secure: str, c01: str, c02: str) -> str:
    """The partner: an SSM parameter whose value the main resource reads via REF."""
    ptype, value = {"secure": ("String", secure), "c01": ("SecureString", c01), "c02": ("String", c02)}[form]
    return (f'resource "aws_ssm_parameter" "src" {{\n  name  = "/@N@/{pname}"\n'
            f'  type  = "{ptype}"\n  value = "{value}"\n}}\n')


def _render(main: str, name: str, **subs: str) -> str:
    for k, v in subs.items():
        main = main.replace(f"@{k}@", v)
    return main.replace("@N@", name)


# ---------------------------------------------------------------- Lambda

_LAMBDA_ROLE = '''
resource "aws_iam_role" "fn" {
  name = "@N@-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}
'''

_LAMBDA = _LAMBDA_ROLE + '''
resource "aws_lambda_function" "fn" {
  function_name = "@N@"
  role          = aws_iam_role.fn.arn
  runtime       = "python3.12"
  handler       = "app.handler"
  filename      = "app.zip"

  environment {
    variables = @V@
  }
}
'''


def _lambda_compound(form: str, name: str) -> str:
    env = f'{{\n      DB_HOST       = "orders-db.internal.example"\n      DB_CREDENTIAL = {REF}\n    }}'
    return _render(_param(form, "orders/db-credential", SECRET_ARN, PW1, PW2) + _LAMBDA, name, V=env)


# ---------------------------------------------------------------- ECS

_ECS = '''
resource "aws_ecs_task_definition" "app" {
  family                   = "@N@"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "256"
  memory                   = "512"
  execution_role_arn       = "arn:aws:iam::111122223333:role/ecsTaskExecutionRole"

  container_definitions = jsonencode([{
    name      = "app"
    image     = "public.ecr.aws/nginx/nginx:1.27"
    essential = true
    @FIELD@
  }])
}
'''


def _ecs_compound(form: str, name: str) -> str:
    field = f'environment = [{{ name = "APP_CREDENTIAL", value = {REF} }}]'
    return _render(_param(form, "app/credential", SECRET_ARN, SAK, API_TOKEN) + _ECS, name, FIELD=field)


# ---------------------------------------------------------------- EC2 instance user data

_EC2 = '''
resource "aws_instance" "app" {
  ami                  = "ami-0c1bc246476a5572b"
  instance_type        = "t3.micro"
  iam_instance_profile = "orders-app"
  user_data            = @V@

  tags = {
    Name = "@N@"
  }
}
'''


def _ec2_compound(form: str, name: str) -> str:
    script = _sh("/opt/orders/bin/start --db-credential '${" + REF + "}'")
    return _render(_param(form, "orders/db-credential", SECRET_ARN, PW1, PW2) + _EC2, name, V=script)


# ---------------------------------------------------------------- CodeBuild

_CB_ROLE = '''
resource "aws_iam_role" "build" {
  name = "@N@-build"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "codebuild.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}
'''

_CB_HEAD = _CB_ROLE + '''
resource "aws_codebuild_project" "app" {
  name         = "@N@"
  service_role = aws_iam_role.build.arn

  artifacts {
    type = "NO_ARTIFACTS"
  }

  environment {
    compute_type = "BUILD_GENERAL1_SMALL"
    image        = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"
    type         = "LINUX_CONTAINER"
  }
'''

_CB_URL = _CB_HEAD + '''
  source {
    type     = "BITBUCKET"
    location = @V@
  }
}
'''


def _cb_url_compound(form: str, name: str) -> str:
    base = "bitbucket.org/example-team/orders-api.git"
    partner = _param(form, "ci/repo-url", f"https://{base}", f"https://x-token-auth:{BB_TOKEN}@{base}",
                     f"https://ci-bot:{PW_URL}@{base}")
    return _render(partner + _CB_URL, name, V=REF)


_CB_SPEC = _CB_HEAD + '''
  source {
    type      = "NO_SOURCE"
    buildspec = @V@
  }
}
'''

_SPEC = "version: 0.2\\nenv:\\n  {env}\\nphases:\\n  build:\\n    commands:\\n      - ./run-migrations.sh\\n"


def _spec(env: str) -> str:
    return '"' + _SPEC.format(env=env) + '"'


def _cb_spec_compound(form: str, name: str) -> str:
    env = 'variables:\\n    DB_CREDENTIAL: \\"${' + REF + '}\\"'
    return _render(_param(form, "orders/db-credential", SECRET_ARN, PW1, PW2) + _CB_SPEC, name, V=_spec(env))


# ---------------------------------------------------------------- Glue connection

_GLUE = '''
resource "aws_glue_connection" "orders" {
  name                  = "@N@"
  connection_type       = "JDBC"
  connection_properties = @V@
}
'''

_JDBC = "jdbc:postgresql://orders-db.internal.example:5432/orders"


def _glue_compound(form: str, name: str) -> str:
    partner = _param(form, "orders/glue-jdbc-url", _JDBC, f"{_JDBC}?user=glue_etl&password={PW_URL}",
                     f"{_JDBC}?user=orders_etl&password={PW_URL2}")
    props = f'{{\n    JDBC_CONNECTION_URL = {REF}\n    SECRET_ID           = "orders/glue-db"\n  }}'
    return _render(partner + _GLUE, name, V=props)


# ---------------------------------------------------------------- SSM String parameter

_SSM = '''
resource "aws_ssm_parameter" "db" {
  name  = "/@N@/@PNAME@"
  type  = "String"
  value = @V@
}
'''


def _ssm_compound(form: str, name: str) -> str:
    db = "orders-db.internal.example"
    partner = _param(form, "orders/source-url", f"postgresql://{db}:5432/orders",
                     f"postgresql://orders_app:{PW_URL}@{db}:5432/orders",
                     f"Server={db};Database=orders;User Id=orders_app;Password={PW2};")
    return _render(partner + _SSM, name, PNAME="orders/db-credential", V=REF)


# ---------------------------------------------------------------- App Runner

_APPRUNNER = '''
resource "aws_apprunner_service" "app" {
  service_name = "@N@"

  source_configuration {
    auto_deployments_enabled = false
    image_repository {
      image_identifier      = "public.ecr.aws/aws-containers/hello-app-runner:latest"
      image_repository_type = "ECR_PUBLIC"
      image_configuration {
        port = "8000"
        @ENV@
      }
    }
  }

  instance_configuration {
    instance_role_arn = "arn:aws:iam::111122223333:role/orders-apprunner-instance"
  }
}
'''


def _apprunner_compound(form: str, name: str) -> str:
    partner = _param(form, "orders/db-credential", SECRET_ARN, PW1, PW2)
    return _render(partner + _APPRUNNER, name, ENV=f"runtime_environment_variables = {{ DB_CREDENTIAL = {REF} }}")


# ---------------------------------------------------------------- Amplify

_AMPLIFY = '''
resource "aws_amplify_app" "web" {
  name                  = "@N@"
  environment_variables = @V@
}
'''


def _amplify_compound(form: str, name: str) -> str:
    env = f'{{\n    API_BASE_URL   = "https://api.example.com"\n    CMS_CREDENTIAL = {REF}\n  }}'
    return _render(_param(form, "web/cms-credential", CMS_SECRET_ARN, API_TOKEN, NPM_TOKEN) + _AMPLIFY, name, V=env)


# ---------------------------------------------------------------- EC2 launch template user data

_LT = '''
resource "aws_launch_template" "app" {
  name          = "@N@"
  image_id      = "ami-0c1bc246476a5572b"
  instance_type = "t3.micro"
  user_data     = base64encode(@V@)

  iam_instance_profile {
    name = "orders-app"
  }
}
'''


def _cc(cmd: str) -> str:
    return '"#cloud-config\\nruncmd:\\n  - ' + cmd + '\\n"'


def _lt_compound(form: str, name: str) -> str:
    cfg = _cc("/opt/orders/bin/start --db-credential '${" + REF + "}'")
    return _render(_param(form, "orders/db-credential", SECRET_ARN, PW1, PW2) + _LT, name, V=cfg)


def _sh(cmd: str) -> str:
    return '"#!/bin/bash\\n' + cmd + '\\n"'


PATTERNS = [
    Pattern(
        pattern_id="sec-lambda-env",
        title="Lambda environment variables hold a credential",
        defect_attribute="aws_lambda_function.environment.variables",
        source="https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html",
        body=_LAMBDA,
        var_type="map(string)",
        secure='{ DB_SECRET_ID = "orders/db-credentials" }',
        secure_alt=f'{{ DB_SECRET_ARN = "{SECRET_ARN}" }}',
        insecure=f'{{ DB_PASSWORD = "{PW1}" }}',
        insecure_alt=f'{{ PAYMENT_API_TOKEN = "{API_TOKEN}" }}',
        compound=_lambda_compound,
        compound_note=(
            PARAM_NOTE + "Here it is the function's DB_CREDENTIAL environment variable: the secure parameter holds "
            "the ARN of a secret created outside the module, and the Lambda guide recommends Secrets Manager instead "
            "of environment variables for database credentials. "
            "https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html " + SSM_TYPES + " " + TF_SSM
        ),
    ),
    Pattern(
        pattern_id="sec-ecs-env",
        title="ECS task passes a credential as a plain environment variable",
        defect_attribute="aws_ecs_task_definition.container_definitions.environment",
        source="https://docs.aws.amazon.com/AmazonECS/latest/developerguide/specifying-sensitive-data.html",
        body=_ECS.replace("@FIELD@", "environment = @V@"),
        var_type="list(object({ name = string, value = string }))",
        secure='[{ name = "APP_ENV", value = "production" }]',
        secure_alt='[{ name = "DEPLOY_KEY_SECRET_ARN", value = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:ci/deploy-key-Ab12Cd" }]',
        insecure=f'[{{ name = "AWS_ACCESS_KEY_ID", value = "{AKID}" }}, {{ name = "AWS_SECRET_ACCESS_KEY", value = "{SAK}" }}]',
        insecure_alt=f'[{{ name = "DB_PASSWORD", value = "{PW1}" }}]',
        compound=_ecs_compound,
        compound_note=(
            PARAM_NOTE + "Here it is the container's APP_CREDENTIAL environment variable: the secure parameter holds "
            "the ARN of a secret created outside the module; c01 holds an IAM secret access key and c02 an API token, "
            "and ECS says to keep such material in Secrets Manager or an encrypted Parameter Store parameter. "
            "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/specifying-sensitive-data.html " + SSM_TYPES
            + " " + TF_SSM
        ),
    ),
    Pattern(
        pattern_id="sec-ec2-userdata",
        title="EC2 instance user data contains a credential",
        defect_attribute="aws_instance.user_data",
        source=EC2_USERDATA,
        body=_EC2,
        var_type="string",
        secure=_sh("/opt/orders/bin/start --db-secret-id orders/db-credentials"),
        secure_alt=_sh("/opt/orders/bin/start --db-password-parameter /orders/db/password"),
        insecure=_sh(f"/opt/orders/bin/start --db-password '{PW1}'"),
        insecure_alt=_sh(f"aws configure set aws_access_key_id {AKID}\\naws configure set aws_secret_access_key {SAK}\\n/opt/orders/bin/start"),
        compound=_ec2_compound,
        compound_note=(
            PARAM_NOTE + "Here it is the instance's user data script: the secure parameter holds the ARN of a secret "
            "created outside the module, and EC2 says user data is not protected and must not hold passwords. "
            + EC2_USERDATA + " " + SSM_TYPES + " " + TF_SSM
        ),
    ),
    Pattern(
        pattern_id="sec-codebuild-repo-url",
        title="CodeBuild Bitbucket source URL contains sign-in credentials",
        defect_attribute="aws_codebuild_project.source.location",
        source="https://docs.aws.amazon.com/securityhub/latest/userguide/codebuild-controls.html#codebuild-1",
        body=_CB_URL,
        var_type="string",
        secure='"https://bitbucket.org/example-team/orders-api.git"',
        secure_alt='"https://bitbucket.org/example-platform/orders-service.git"',
        insecure=f'"https://ci-bot:{PW_URL}@bitbucket.org/example-team/orders-api.git"',
        insecure_alt=f'"https://x-token-auth:{BB_TOKEN}@bitbucket.org/example-team/orders-api.git"',
        compound=_cb_url_compound,
        compound_note=(
            PARAM_NOTE + "Here it is the project's Bitbucket source location: the secure parameter holds the URL "
            "without credentials; c01 holds a URL with an access token and c02 a URL with a user name and password, "
            "which CodeBuild.1 fails. "
            "https://docs.aws.amazon.com/securityhub/latest/userguide/codebuild-controls.html#codebuild-1 "
            + SSM_TYPES + " " + TF_SSM
        ),
    ),
    Pattern(
        pattern_id="sec-codebuild-buildspec",
        title="CodeBuild buildspec sets a credential as a plain-text variable",
        defect_attribute="aws_codebuild_project.source.buildspec",
        source="https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html#build-spec.env.variables",
        body=_CB_SPEC,
        var_type="string",
        secure=_spec("secrets-manager:\\n    DB_PASSWORD: orders/db-credentials:password"),
        secure_alt=_spec("parameter-store:\\n    DB_PASSWORD: /orders/db/password"),
        insecure=_spec(f'variables:\\n    DB_PASSWORD: \\"{PW1}\\"'),
        insecure_alt=_spec(f"variables:\\n    AWS_ACCESS_KEY_ID: {AKID}\\n    AWS_SECRET_ACCESS_KEY: {SAK}"),
        compound=_cb_spec_compound,
        compound_note=(
            PARAM_NOTE + "Here it is a variable under env/variables in the buildspec: the secure parameter holds "
            "the ARN of a secret created outside the module, and CodeBuild strongly discourages sensitive values in "
            "env/variables. "
            "https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html#build-spec.env.variables "
            + SSM_TYPES + " " + TF_SSM
        ),
    ),
    Pattern(
        pattern_id="sec-glue-connection",
        title="Glue connection supplies the database password directly",
        defect_attribute="aws_glue_connection.connection_properties",
        source="https://docs.aws.amazon.com/glue/latest/dg/connection-properties.html#connection-properties-jdbc",
        body=_GLUE,
        var_type="map(string)",
        secure=f'{{ JDBC_CONNECTION_URL = "{_JDBC}", SECRET_ID = "orders/glue-db" }}',
        secure_alt='{ JDBC_CONNECTION_URL = "jdbc:mysql://orders-db.internal.example:3306/orders", SECRET_ID = "orders/glue-mysql" }',
        insecure=f'{{ JDBC_CONNECTION_URL = "{_JDBC}", USERNAME = "glue_etl", PASSWORD = "{PW1}" }}',
        insecure_alt=f'{{ JDBC_CONNECTION_URL = "{_JDBC}?user=glue_etl&password={PW_URL}", SECRET_ID = "orders/glue-db" }}',
        compound=_glue_compound,
        compound_note=(
            PARAM_NOTE + "Here it is the connection's JDBC_CONNECTION_URL: the secure parameter holds the URL "
            "without credentials and the connection reads them from the secret named in SECRET_ID; c01 and c02 hold "
            "URLs with a user name and password, while Glue recommends Secrets Manager for connection credentials. "
            "https://docs.aws.amazon.com/glue/latest/dg/connection-properties-secrets-manager.html " + SSM_TYPES
            + " " + TF_SSM
        ),
    ),
    Pattern(
        pattern_id="sec-ssm-string-param",
        title="SSM String parameter holds a credential",
        defect_attribute="aws_ssm_parameter.value",
        source=SSM_TYPES,
        body=_SSM.replace("@PNAME@", "orders/database-url"),
        var_type="string",
        secure='"postgresql://orders-db.internal.example:5432/orders"',
        secure_alt='"postgresql://orders-db-replica.internal.example:5432/orders"',
        insecure=f'"postgresql://orders_app:{PW_URL}@orders-db.internal.example:5432/orders"',
        insecure_alt=f'"Server=orders-db.internal.example;Database=orders;User Id=orders_app;Password={PW2};"',
        compound=_ssm_compound,
        compound_note=(
            PARAM_NOTE + "Here the main resource is itself a String parameter that copies the value: the secure "
            "parameter holds a database URL without credentials; c01 and c02 hold connection strings with a "
            "password, which then sit in a String parameter that Parameter Store says must not hold sensitive data. "
            + SSM_TYPES + " " + TF_SSM
        ),
    ),
    Pattern(
        pattern_id="sec-apprunner-env",
        title="App Runner plain-text environment variable holds a credential",
        defect_attribute="aws_apprunner_service.source_configuration.image_repository.image_configuration.runtime_environment_variables",
        source="https://docs.aws.amazon.com/apprunner/latest/dg/env-variable.html",
        body=_APPRUNNER.replace("@ENV@", "runtime_environment_variables = @V@"),
        var_type="map(string)",
        secure=f'{{ DB_SECRET_ARN = "{SECRET_ARN}" }}',
        secure_alt='{ LOG_LEVEL = "info", DB_HOST = "orders-db.internal.example" }',
        insecure=f'{{ DB_PASSWORD = "{PW1}" }}',
        insecure_alt=f'{{ PAYMENT_API_TOKEN = "{API_TOKEN}" }}',
        compound=_apprunner_compound,
        compound_note=(
            PARAM_NOTE + "Here it is a Plain Text runtime environment variable: the secure parameter holds the ARN "
            "of a secret created outside the module, and App Runner says not to reference sensitive data in Plain "
            "Text. https://docs.aws.amazon.com/apprunner/latest/dg/env-variable.html " + SSM_TYPES + " " + TF_SSM
        ),
    ),
    Pattern(
        pattern_id="sec-amplify-env",
        title="Amplify app environment variables hold a secret token",
        defect_attribute="aws_amplify_app.environment_variables",
        source="https://docs.aws.amazon.com/amplify/latest/userguide/environment-variables.html",
        body=_AMPLIFY,
        var_type="map(string)",
        secure='{ API_BASE_URL = "https://api.example.com" }',
        secure_alt='{ API_BASE_URL = "https://api.example.com", BUILD_ENV = "production" }',
        insecure=f'{{ CMS_API_TOKEN = "{API_TOKEN}" }}',
        insecure_alt=f'{{ NPM_TOKEN = "{NPM_TOKEN}" }}',
        compound=_amplify_compound,
        compound_note=(
            PARAM_NOTE + "Here it is the app's CMS_CREDENTIAL environment variable: the secure parameter holds the "
            "ARN of a secret created outside the module, and Amplify says not to use environment variables to store "
            "secrets. https://docs.aws.amazon.com/amplify/latest/userguide/environment-variables.html " + SSM_TYPES
            + " " + TF_SSM
        ),
    ),
    Pattern(
        pattern_id="sec-launch-template-userdata",
        title="EC2 launch template user data contains a credential",
        defect_attribute="aws_launch_template.user_data",
        source=EC2_USERDATA,
        body=_LT,
        var_type="string",
        secure=_cc("/opt/orders/bin/start --db-secret-id orders/db-credentials"),
        secure_alt=_cc("/opt/orders/bin/start --db-password-parameter /orders/db/password"),
        insecure=_cc(f"/opt/orders/bin/start --db-password '{PW1}'"),
        insecure_alt=_cc(f"aws configure set aws_access_key_id {AKID}\\n  - aws configure set aws_secret_access_key {SAK}"),
        compound=_lt_compound,
        compound_note=(
            PARAM_NOTE + "Here it is the launch template's cloud-config user data: the secure parameter holds "
            "the ARN of a secret created outside the module, and EC2 says user data is not protected and must not "
            "hold passwords. " + EC2_USERDATA + " " + SSM_TYPES + " " + TF_SSM
        ),
    ),
]
