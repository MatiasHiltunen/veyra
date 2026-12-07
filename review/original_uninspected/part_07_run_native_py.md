# ORIGINAL snapshot: native_owner/run_native.py

Part 07; payload lines 265–267. These are original bytes, not revised code or review conclusions.

Source byte length: 16573; source SHA-256: `48bb384354ed3d42bfe2082370bbb8adc280006baf06607325bee93bae8e4a62`.

Payload encoding: utf-8; payload bytes in this part: 100; payload SHA-256: `1c617bd4ac529548f2d0965fd30ac9a69d89e174e43f5d2691428fb95409f259`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
    args=parser.parse_args()
    if args.deps:sys.path.insert(0,str(args.deps.resolve()))
    run()
<!-- PAYLOAD END -->
````
