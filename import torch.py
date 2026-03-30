import torch

if torch.cuda.is_available():
    print("PyTorch can access the GPU!")
    print("GPU Name:", torch.cuda.get_device_name(0))
else:
    print("PyTorch cannot access the GPU.")
