
import yaml

with open("policies.yaml", "r") as file:
    policies = yaml.safe_load(file)

print("YAML loaded successfully!")
print(policies)
