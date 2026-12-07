The hosted authentication bundle is generated into `hosted/` by `make web-build`.
The standard binary and image embed these assets for the HTTPS principal listener.
A Go-only build can serve the API without the hosted interaction.
