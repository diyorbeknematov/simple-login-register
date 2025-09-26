package controllers

import (
	"authentication/config"
	"authentication/helpers"
	"authentication/models"
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

var validate = validator.New()
var userCollection = config.OpenCollection("users")

func Signup() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		var user models.User

		//Get user input
		if err := ctx.BindJSON(&user); err != nil {
			ctx.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		// validate user input
		if validationErr := validate.Struct(user); validationErr != nil {
			ctx.JSON(http.StatusBadRequest, gin.H{"error": validationErr.Error()})
			return
		}

		count, err := userCollection.CountDocuments(ctx, bson.M{
			"$or": []bson.M{
				{"email": user.Email},
			},
		})

		if err != nil {
			ctx.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}

		if count > 0 {
			ctx.JSON(http.StatusBadRequest, gin.H{"error": "Email or phone number already exists"})
			return
		}

		user.Password = helpers.HashPassword(user.Password)
		user.Role = helpers.PointerToString("USER")
		user.CreatedAt = time.Now()
		user.UpdatedAt = time.Now()
		user.ID = primitive.NewObjectID()
		user.UserID = user.ID.Hex()
		accessToken, refreshToken := helpers.GenerateToken(*user.Email, user.UserID, *user.Role)
		user.Token = &accessToken
		user.RefreshToken = &refreshToken

		_, insertErr := userCollection.InsertOne(c, user)
		if insertErr != nil {
			ctx.JSON(http.StatusInternalServerError, gin.H{"error": insertErr.Error()})
			return
		}

		ctx.JSON(http.StatusCreated, gin.H{"message": "User createad successfully"})
	}
}

func Login() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		var user models.User
		var foundUser models.User

		if err := ctx.BindJSON(&user); err != nil {
			ctx.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		err := userCollection.FindOne(c, bson.M{"email": user.Email}).Decode(&foundUser)
		if err != nil {
			ctx.JSON(http.StatusBadRequest, gin.H{"error": "invalid email or password"})
		}
		passwordIsValid, msg := helpers.VerifyPassword(*foundUser.Password, *user.Password)
		if !passwordIsValid {
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": msg})
		}

		token, refreshToken := helpers.GenerateToken(*foundUser.Email, foundUser.UserID, *foundUser.Role)
		helpers.UpdateAllToken(token, refreshToken, foundUser.UserID)

		ctx.JSON(http.StatusOK, gin.H{
			"user":          foundUser,
			"token":         token,
			"refresh_token": refreshToken,
		})
	}
}

func GetUsers() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		//Retrieve claims from context
		claims, exists := ctx.Get("claims")
		if exists {
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
			return
		}

		tokenClaims, ok := claims.(*helpers.Claims)
		if !ok {
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid claims"})
			return
		}

		if tokenClaims.Role != "ADMIN" {
			ctx.JSON(http.StatusUnauthorized, gin.H{"message": "Unauthorized"})
			return
		}

		c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		cursor, err := userCollection.Find(c, bson.M{})
		if err != nil {
			ctx.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		defer cursor.Close(c)

		var users []models.User
		if err := cursor.All(c, &users); err != nil {
			ctx.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}

		ctx.JSON(http.StatusOK, users)
	}
}

func GetUser() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		requestUserId := ctx.Param("id")

		claims, exists := ctx.Get("claims")
		if exists {
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
			return
		}

		tokenClaims, ok := claims.(*helpers.Claims)
		if !ok {
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid claims"})
			return
		}

		userType := tokenClaims.Role
		tokenUserID := tokenClaims.UserID

		if userType != "Admin" && tokenUserID != requestUserId {
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
			return
		}

		c, cansel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cansel()

		var user models.User
		err := userCollection.FindOne(c, bson.M{"user_id": requestUserId}).Decode(&user)
		if err != nil {
			ctx.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}

		ctx.JSON(http.StatusOK, user)
	}
}
