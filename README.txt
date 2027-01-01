SIMPLE VOTING — PROST C# PROTOTIP (.NET 10)
===========================================
1 proekt. 1 fail s kod (Program.cs). Bez NuGet paketi. Bez skriptove. Bez portove.

Kak da go pusnes:
1. Razarhivirai SimpleVoting.zip v obiknovena papka (napr. Desktop).
2. Otvori SimpleVoting.sln vav Visual Studio.
3. Natisni zelenoto kopche Run (ili F5).

Ili prez terminal v papkata SimpleVoting:
  dotnet run

Menyu:
1 - Glasuvai (slqp RSA podpis -> anonimen glas -> kvórum 2/3)
2 - Prosledi svoq glas po Receipt kod (+ Salt za dokazatelstvo)
3 - Rezultati i anonimen publichno proverim registar
4 - Proveri celostta na mrejata (Node1, Node2, Node3)
5 - Demo: podmeni glas v Node2 (simulaciq na izmama) i popravka
6 - Demo: spri/pusni Node3 (pokazva rabota s kvórum 2/3)
7 - Izchisti vsichki danni (novo demo)

Zabelezhka za zashtitata:
- 3-te vazela sa simulirani kato 3 nezavisimi obekta sas sobstveni JSON failove (node1.json, node2.json, node3.json) v edno konzolno prilojenie.
- Uchebna Chaum RSA slqpa shema (v produkciq se polzva RFC 9474 / PSS padding).
