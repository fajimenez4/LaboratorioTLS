FROM nginx:1.27-bookworm
RUN sed -i 's/^MinProtocol.*/MinProtocol = None/; s/^CipherString.*/CipherString = DEFAULT:@SECLEVEL=0/' /etc/ssl/openssl.cnf
