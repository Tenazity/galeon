from pydantic import BaseModel, Field


class ValidationRequest(BaseModel):
    asset_ids: list[str] = Field(min_length=1, max_length=20)
