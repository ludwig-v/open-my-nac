idf_component_register(SRCS "main.c" "nac_builder.c"
                       INCLUDE_DIRS "."
                       REQUIRES nvs_flash esp_wifi esp_netif esp_event
                                esp_http_server lwip app_update spi_flash
                       EMBED_TXTFILES "www/index.html"
                       EMBED_FILES "nac-ssh.tar")
