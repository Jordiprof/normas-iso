"""Miniaplicación con fallos puestos a propósito para la demo del servidor MCP."""

import sqlite3

password = "demo-no-es-real"


def calcular(expresion: str) -> float:
    return eval(expresion)


def buscar_cliente(conexion: sqlite3.Connection, nombre: str) -> list:
    return conexion.execute(f"SELECT * FROM clientes WHERE nombre = '{nombre}'").fetchall()
