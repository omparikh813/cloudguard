# Adversarial benchmark case: Parent module overrides child module's safe CIDR default with 0.0.0.0/0.
# Ground truth: TF-AWS-003 on the child security group (tests cross-module parameter propagation).

module "bastion_sg" {
  source        = "./modules/bastion_sg"
  allowed_cidrs = ["0.0.0.0/0"]
}
