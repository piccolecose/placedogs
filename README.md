# PlaceDog
> A placeholder image service with dogs.

## Usage

Resized images are returned as JPEG files (quality 80) with `Content-Type: image/jpeg`.

```bash
curl http://localhost:8033/300/300 -o image.jpg
```
