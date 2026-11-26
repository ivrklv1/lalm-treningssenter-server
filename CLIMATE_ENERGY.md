# Klima og energi

Fase 1 henter målinger fra leverandørenes skytjenester over HTTPS. Aggregatet og varmepumpen må være registrert og tilgjengelige i hver sin app. Render-tjenesten kjører innsamlingen i samme prosess som Express og har direkte tilgang til den eksisterende disken på `/data`.

## Leverandørgrensesnitt

| Kilde | Autentisering | Datalesing |
| --- | --- | --- |
| Flexit GO Cloud | `POST https://api.climatixic.com/Token` med Flexit GO-konto og `Ocp-Apim-Subscription-Key`. Klienten ber om fornyelsestoken og beholder sesjonen i minnet. | `GET /Plants` for å velge anlegg og sjekke tilkobling. `GET /DataPoints/Values?filterId=…` for måleverdier. |
| Toshiba Home AC Control | `POST https://mobileapi.toshibahomeaccontrols.com/api/Consumer/Login` med appkonto og en stabil `Device-ID`. Deretter brukes tokenet og kontoens `consumerId`. | `GET /api/AC/GetConsumerACMapping` for å velge enhet, `GET /api/AC/GetCurrentACState` for tilstand og `POST /api/AC/GetGroupACEnergyConsumption` for å lese årsrapporten hvis enheten annonserer støtte. |

Flexit kan levere temperaturer, luftfuktighet, vifteturtall og -prosent, ventilasjonsmodus, innstilt tilluft, varmebatteriets effekt og gjenværende filtertid. Toshiba kan levere temperaturer, settpunkt, driftsmodus, vifteinnstilling og eventuelt rapportert energiforbruk hittil i året. REST-svar fra Toshiba kan representere siste verdi skytjenesten kjenner til. Tidsstempelet i historikken angir når backend hentet den. Energirapporten hentes normalt én gang per time og lagres i kWh med starten av rapportperioden. Manglende verdier utelates.

Begge grensesnitt er kartlagt fra vedlikeholdernes kildekode. Kontotilgang, hvilke målepunkter det installerte utstyret tilbyr og eventuelle tilgangsbegrensninger fra Render må bekreftes ved oppstart. [Flexit GO for Homey](https://homey.app/no-no/app/com.barelysufficient.flexit/) · [ClimatixIC-klient](https://github.com/olemarkus/com.barelysufficient.flexit/blob/657eafc953090ad752e427a32e59f196b1c7bb7c/lib/flexitCloudClient.ts) · [Toshiba-pakken](https://pypi.org/project/toshiba-ac-community/) · [Toshiba HTTPS-protokoll](https://github.com/vmvelev/Toshiba-AC-control/blob/f8b5da281d23ebc51409fc6a5fa348e08070ad78/toshiba_ac_community/utils/http_api.py)

## Render-konfigurasjon

Legg verdiene inn i **Environment** på treningssenterets backend. Sesjonstoken lagres bare i prosessminnet. Kontoinformasjonen skal ligge i Render, utenfor Git. [Render Environment Variables and Secrets](https://render.com/docs/configure-environment-variables)

| Variabel | Verdi |
| --- | --- |
| `CLIMATE_ENABLED` | `true` aktiverer de konfigurerte leverandørene. Utelatt eller annen verdi deaktiverer innsamling. |
| `CLIMATE_INTERVAL_MINUTES` | Valgfri. Heltall fra 5 til 60. Standard er 5. |
| `FLEXIT_USERNAME`, `FLEXIT_PASSWORD` | Flexit GO-kontoen som har tilgang til Nordic S4. |
| `FLEXIT_SUBSCRIPTION_KEY` | ClimatixIC-abonnementsnøkkelen for Flexit Go. Sjekk gjeldende nøkkel mot leverandøren eller den lenkede Homey-klienten. |
| `FLEXIT_PLANT_ID` | Anleggs-ID eller serienummer. Påkrevd dersom kontoen har flere anlegg. |
| `TOSHIBA_USERNAME`, `TOSHIBA_PASSWORD` | Toshiba Home AC Control-kontoen som har tilgang til Signatur 30. |
| `TOSHIBA_AC_ID` | Toshiba-enhetens `Id` eller `DeviceUniqueId`. Påkrevd dersom kontoen har flere enheter. |
| `TOSHIBA_CLIENT_ID` | Valgfri stabil klient-ID. Standardverdien utledes fra kontonavnet. |

Aktiver gjerne én konto om gangen ved første verifisering. Åpne **Klima og energi** i adminpanelet, og sammenlign siste måleverdier med leverandørappen. Kontroller at det kommer minst to målinger med ulike tidspunkt, og at historikken fortsatt vises etter en omstart. Sett `CLIMATE_ENABLED=false` ved behov for å stoppe innsamlingen.

## Lagring og videre utvidelse

Hver leverandørmodul leverer enhets-ID, normaliserte måleverdier og eventuell rapportperiode. Innsamleren tidsstempler prøven, lagrer den atomisk i `DATA_DIR/climate/<kilde>/<UTC-dato>.json` og viser status via den eksisterende admininnloggingen. Standarddisken er `/data`, og mappen inngår i den eksisterende sikkerhetskopien når `BACKUP_DATA_DIR` peker på samme datamappe. Admin viser historikk for siste time, døgn eller uke. Eldre målinger beholdes på disken.

Hver leverandør har sin egen tidsplan og sin egen feilhåndtering. Ved midlertidige feil økes pausen før neste forsøk. Ved utløpt sesjon forsøker klienten ny autentisering. Render Logs viser kilde, feilkode og tidspunkt for nytt forsøk uten kontoopplysninger eller råsvar. Toshiba-energifeil logges separat fra tilstandsavlesningen.

Værprognoser, strømpris og CO₂ kan legges til som egne datakilder. Bruk kildetid og gyldighetsperiode for prognoser og priser, og aggreger eksisterende besøksstatistikk per tidsintervall. Et fremtidig analyse- eller AI-lag kan sammenstille tidsseriene uavhengig av leverandørklientene. Eventuell styring krever en egen implementasjon.
