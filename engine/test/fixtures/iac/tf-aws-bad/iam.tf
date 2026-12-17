resource "aws_iam_policy" "admin" {
  name   = "admin"
  policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [{ "Effect": "Allow", "Action": "*", "Resource": "*" }]
}
POLICY
}

resource "aws_lb" "web" {
  name               = "web"
  internal           = false
  load_balancer_type = "application"
}

resource "aws_api_gateway_stage" "prod" {
  stage_name    = "prod"
  rest_api_id   = aws_api_gateway_rest_api.api.id
  deployment_id = aws_api_gateway_deployment.d.id
}

resource "aws_lambda_function" "fn" {
  function_name = "fn"
  environment {
    variables = {
      LOG_LEVEL = "info"
      API_TOKEN = "CanaryTok3n-9f8e7d6c5b4a"
    }
  }
}

resource "aws_ecs_task_definition" "task" {
  family = "task"
  container_definitions = jsonencode([{
    name = "app"
    environment = [
      { name = "DB_HOST", value = "db.internal" },
      { name = "DB_PASSWORD", value = "Canary-Pl41n-Pass" }
    ]
  }])
}
